package vrclient

import (
	"context"
	"fmt"
	"math/big"

	ethcommon "github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	vrword "github.com/unicitynetwork/bft-core/core/encoding/word"
)

// PauseRun is how long governed elections have paused committee changes: the elections that assessed Hold in a row, ending at the latest
// one. The registry stores only the latest assessment and no counter, so the run is rebuilt from the election logs and the registry's
// state at their blocks. A node that no longer serves that state leaves it incomplete.
type PauseRun struct {
	// Attempt is the latest assessment the run was derived from.
	Attempt uint64 `json:"attempt"`
	// Elections paused in a row; 0 when the latest election did not pause. When not Complete it is a lower bound.
	Elections uint64 `json:"elections"`
	Complete  bool   `json:"complete"`
	// Since is the first paused election of the run that is known (nil when not paused).
	Since *QualityClock `json:"since,omitempty"`
	// LastUnpaused is the last election that did not pause; nil when unknown or there was none.
	LastUnpaused *QualityClock `json:"lastUnpaused,omitempty"`
	// Turns is the policy's number of turns in a full observation window per member; 0 when not read.
	Turns uint64 `json:"turns,omitempty"`
}

// The search back ends after pauseLogWindows windows: enough elections for test intervals, while for long intervals the endpoint usually
// has dropped the old state anyway.
const (
	pauseLogWindow  = 10000
	pauseLogWindows = 20
)

var (
	electionOpenedTopic = ethcommon.Hash(vrword.Keccak([]byte("ElectionOpened(bytes32,uint64,bytes32,bytes32,bytes32)")))
	noCandidateTopic    = ethcommon.Hash(vrword.Keccak([]byte("NoCandidate(bytes32,uint64,uint8,bytes32)")))
)

type electionLog struct {
	Address     ethcommon.Address `json:"address"`
	Topics      []ethcommon.Hash  `json:"topics"`
	Data        hexutil.Bytes     `json:"data"`
	BlockNumber hexutil.Uint64    `json:"blockNumber"`
}

// PauseRun derives the run ending at last, read at block head. prior is an earlier answer of this function (nil on a first read): the
// search stops where it meets it, so a long-running reader needs no old state for elections it has already seen. A failed read is not an
// error: the run is then incomplete.
func (c *Client) PauseRun(ctx context.Context, election ethcommon.Address, head uint64, last *QualityAssessmentStatus, prior *PauseRun) PauseRun {
	if last == nil {
		return PauseRun{Complete: true}
	}
	if last.Mode != "Hold" {
		at := last.EvaluatedAt
		return PauseRun{Attempt: last.Attempt, Complete: true, LastUnpaused: &at}
	}
	if prior != nil && prior.Attempt == last.Attempt && prior.Elections > 0 {
		return *prior
	}
	first := last.EvaluatedAt
	run := PauseRun{Attempt: last.Attempt, Elections: 1, Since: &first}
	if policy, err := c.qualityWords(ctx, "qualityPolicy()", QualityPolicyWords*32); err == nil && len(policy) == QualityPolicyWords*32 {
		r := qualityWordReader{raw: policy}
		run.Turns = r.uint(4, 8)
	}
	c.walkPauses(ctx, election, head, prior, &run)
	return run
}

// walkPauses extends run backwards, one attempt at a time, until an election that did not pause.
func (c *Client) walkPauses(ctx context.Context, election ethcommon.Address, head uint64, prior *PauseRun, run *PauseRun) {
	want := run.Attempt - 1
	// done reports that the run needs no older election: attempt want does not exist, or prior already covers it.
	done := func() bool {
		switch {
		case want == 0:
			run.Complete = true
		case prior != nil && prior.Attempt == want:
			if prior.Elections > 0 {
				run.Elections += prior.Elections
				run.Since = prior.Since
			}
			run.Complete, run.LastUnpaused = prior.Complete, prior.LastUnpaused
		default:
			return false
		}
		return true
	}
	if done() {
		return
	}
	to := head
	for range pauseLogWindows {
		from := to - min(to, pauseLogWindow-1)
		var logs []electionLog
		if err := c.RPC.CallContext(ctx, &logs, "eth_getLogs", map[string]any{"address": election, "fromBlock": hexutil.Uint64(from),
			"toBlock": hexutil.Uint64(to), "topics": []any{[]ethcommon.Hash{electionOpenedTopic, noCandidateTopic}}}); err != nil {
			return
		}
		for i := len(logs) - 1; i >= 0; i-- {
			l := logs[i]
			if l.Address != election || len(l.Topics) != 2 || len(l.Data) < 32 {
				return
			}
			attempt := new(big.Int).SetBytes(l.Data[:32])
			if attempt.IsUint64() && attempt.Uint64() >= run.Attempt {
				continue
			}
			if !attempt.IsUint64() || attempt.Uint64() != want {
				return // an election is missing from the answer
			}
			if l.Topics[0] == electionOpenedTopic { // a reservation: that election did not pause
				run.Complete = true
				if r, err := c.Result(ctx, election, l.Topics[1]); err == nil {
					run.LastUnpaused = &QualityClock{Progress: r.Progress, UCTime: r.UcTime}
				}
				return
			}
			// NoCandidate does not say why: read the assessment as it was at that block.
			a, err := c.assessmentAt(ctx, uint64(l.BlockNumber))
			if err != nil || a == nil || a.Attempt != want {
				return
			}
			at := a.EvaluatedAt
			if a.Mode != "Hold" {
				run.Complete, run.LastUnpaused = true, &at
				return
			}
			run.Elections, run.Since = run.Elections+1, &at
			want--
			if done() {
				return
			}
		}
		if from == 0 {
			return
		}
		to = from - 1
	}
}

func (c *Client) assessmentAt(ctx context.Context, block uint64) (*QualityAssessmentStatus, error) {
	then := *c
	then.Block, then.BlockHash = hexutil.EncodeUint64(block), ""
	raw, err := then.qualityWords(ctx, "lastAssessment()", 128*1024)
	if err != nil {
		return nil, fmt.Errorf("at block %d: %w", block, err)
	}
	return readQualityAssessment(raw)
}
