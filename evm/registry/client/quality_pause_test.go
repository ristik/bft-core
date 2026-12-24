package vrclient_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"testing"

	ethcommon "github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/stretchr/testify/require"
	vrword "github.com/unicitynetwork/bft-core/core/encoding/word"
	vrclient "github.com/unicitynetwork/bft-core/evm/registry/client"
	"github.com/unicitynetwork/bft-core/evm/registry/client/vrfake"
)

const pauseHead = uint64(100_000)

var pauseElection = ethcommon.HexToAddress("0xe1ec")

// pauseChain has one election per 1000 blocks: attempt i at block 1000*i with progress 10*i and UC time 100*i.
type pauseChain struct {
	modes  []uint64 // mode of attempt i+1: 0 Hold, 1 Routine
	opened map[uint64]bool
	pruned uint64 // state below this block is gone
	hidden uint64 // this attempt's log is not served
	calls  int
}

func (p *pauseChain) assessment(attempt uint64) []byte {
	return vrfake.Assessment(attempt, 10*attempt, 100*attempt, p.modes[attempt-1], 40, 5)
}

func (p *pauseChain) CallContext(_ context.Context, result any, method string, args ...any) error {
	p.calls++
	selector := func(s string) string { h := vrword.Keccak([]byte(s)); return hexutil.Encode(h[:4]) }
	switch method {
	case "eth_getLogs":
		q := args[0].(map[string]any)
		from, to := uint64(q["fromBlock"].(hexutil.Uint64)), uint64(q["toBlock"].(hexutil.Uint64))
		var logs []map[string]any
		for i := range p.modes {
			attempt := uint64(i + 1)
			block := 1000 * attempt
			if block < from || block > to || attempt == p.hidden {
				continue
			}
			event := "NoCandidate(bytes32,uint64,uint8,bytes32)"
			if p.opened[attempt] {
				event = "ElectionOpened(bytes32,uint64,bytes32,bytes32,bytes32)"
			}
			data := vrword.Encode(vrword.U64(attempt), vrword.U64(0))
			logs = append(logs, map[string]any{"address": pauseElection, "blockNumber": hexutil.Uint64(block), "data": hexutil.Bytes(data),
				"topics": []ethcommon.Hash{ethcommon.Hash(vrword.Keccak([]byte(event))), ethcommon.Hash(vrword.U64(attempt))}})
		}
		raw, err := json.Marshal(logs)
		if err != nil {
			return err
		}
		return json.Unmarshal(raw, result)
	case "eth_call":
		data := args[0].(map[string]any)["data"].(hexutil.Bytes)
		switch hexutil.Encode(data[:4]) {
		case selector("qualityPolicy()"):
			words := make([]vrword.Word, vrclient.QualityPolicyWords)
			words[4] = vrword.U64(8)
			*result.(*hexutil.Bytes) = vrword.Encode(words...)
		case selector("lastAssessment()"):
			block, err := hexutil.DecodeUint64(args[1].(string))
			if err != nil {
				return err
			}
			if block < p.pruned {
				return errors.New("missing trie node")
			}
			*result.(*hexutil.Bytes) = p.assessment(block / 1000)
		case selector("result(bytes32)"):
			attempt := new(vrword.Word)
			copy(attempt[:], data[4:])
			i, err := vrword.WordUint(*attempt, 64)
			if err != nil {
				return err
			}
			b, err := vrclient.PosPublishABI.Methods["result"].Outputs.Pack(vrclient.ResultRecord{Attempt: i, Progress: 10 * i, UcTime: 100 * i})
			if err != nil {
				return err
			}
			*result.(*hexutil.Bytes) = b
		default:
			return fmt.Errorf("unexpected call %x", data[:4])
		}
		return nil
	}
	return fmt.Errorf("unexpected %s", method)
}

func (p *pauseChain) run(prior *vrclient.PauseRun) vrclient.PauseRun {
	attempt := uint64(len(p.modes))
	last := &vrclient.QualityAssessmentStatus{Attempt: attempt, Mode: "Routine", EvaluatedAt: vrclient.QualityClock{Progress: 10 * attempt, UCTime: 100 * attempt}}
	if p.modes[attempt-1] == 0 {
		last.Mode = "Hold"
	}
	return vrclient.New(p, vrclient.DefaultRegistry).PauseRun(context.Background(), pauseElection, pauseHead, last, prior)
}

func clock(attempt uint64) *vrclient.QualityClock {
	return &vrclient.QualityClock{Progress: 10 * attempt, UCTime: 100 * attempt}
}

func TestPauseRun(t *testing.T) {
	// attempt 2 changed nothing without pausing; 3, 4 and 5 paused
	history := []uint64{1, 1, 0, 0, 0}

	t.Run("not paused", func(t *testing.T) {
		p := &pauseChain{modes: []uint64{0, 1}}
		require.Equal(t, vrclient.PauseRun{Attempt: 2, Complete: true, LastUnpaused: clock(2)}, p.run(nil))
		require.Zero(t, p.calls, "no history is read without a pause")
	})
	t.Run("no election yet", func(t *testing.T) {
		require.Equal(t, vrclient.PauseRun{Complete: true}, vrclient.New(&pauseChain{}, vrclient.DefaultRegistry).PauseRun(context.Background(), pauseElection, pauseHead, nil, nil))
	})
	t.Run("counts back to an election that did not pause", func(t *testing.T) {
		p := &pauseChain{modes: history}
		require.Equal(t, vrclient.PauseRun{Attempt: 5, Elections: 3, Complete: true, Since: clock(3), LastUnpaused: clock(2), Turns: 8}, p.run(nil))
	})
	t.Run("a reservation ends the run without old state", func(t *testing.T) {
		p := &pauseChain{modes: history, opened: map[uint64]bool{2: true}, pruned: 3000}
		require.Equal(t, vrclient.PauseRun{Attempt: 5, Elections: 3, Complete: true, Since: clock(3), LastUnpaused: clock(2), Turns: 8}, p.run(nil))
	})
	t.Run("the first election paused", func(t *testing.T) {
		p := &pauseChain{modes: []uint64{0, 0}}
		require.Equal(t, vrclient.PauseRun{Attempt: 2, Elections: 2, Complete: true, Since: clock(1), Turns: 8}, p.run(nil))
	})
	t.Run("dropped state leaves a lower bound", func(t *testing.T) {
		p := &pauseChain{modes: history, pruned: 4000}
		require.Equal(t, vrclient.PauseRun{Attempt: 5, Elections: 2, Since: clock(4), Turns: 8}, p.run(nil))
	})
	t.Run("a missing log leaves a lower bound", func(t *testing.T) {
		p := &pauseChain{modes: history, hidden: 4}
		require.Equal(t, vrclient.PauseRun{Attempt: 5, Elections: 1, Since: clock(5), Turns: 8}, p.run(nil))
	})
	t.Run("an earlier answer replaces the old state", func(t *testing.T) {
		p := &pauseChain{modes: history[:4]}
		prior := p.run(nil)
		p.modes, p.pruned = history, pauseHead
		require.Equal(t, vrclient.PauseRun{Attempt: 5, Elections: 3, Complete: true, Since: clock(3), LastUnpaused: clock(2), Turns: 8}, p.run(&prior))

		p = &pauseChain{modes: []uint64{1}}
		prior = p.run(nil)
		p.modes, p.pruned = []uint64{1, 0}, pauseHead
		require.Equal(t, vrclient.PauseRun{Attempt: 2, Elections: 1, Complete: true, Since: clock(2), LastUnpaused: clock(1), Turns: 8}, p.run(&prior))
	})
}
