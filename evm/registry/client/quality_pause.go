package vrclient

import (
	"context"
	"fmt"
	"math/big"
	"time"

	ethcommon "github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	vrword "github.com/unicitynetwork/bft-core/core/encoding/word"
)

// PauseRun is how long governed elections have paused committee changes: the elections that assessed Hold in a row, ending at the latest
// one. The registry stores only the latest assessment and no counter, so the run is rebuilt from the election logs and the registry's
// state at their blocks. A node that no longer serves that state leaves it incomplete.
type PauseRun struct {
	// Attempt is the latest assessment of the run.
	Attempt uint64 `json:"attempt"`
	// Elections paused in a row; 0 when the latest election did not pause. When not Complete it is a lower bound.
	Elections uint64 `json:"elections"`
	Complete  bool   `json:"complete"`
	// Since is the first paused election of the run that is known (nil when not paused).
	Since *QualityClock `json:"since,omitempty"`
	// LastUnpaused is the last election that did not pause; nil when unknown or there was none.
	LastUnpaused *QualityClock `json:"lastUnpaused,omitempty"`
}

// FollowPause derives the run ending at last from an earlier answer, without reading anything. Without one that reaches last, the run is
// only last itself and incomplete.
func FollowPause(last *QualityAssessmentStatus, prior *PauseRun) PauseRun {
	if last == nil {
		return PauseRun{Complete: true}
	}
	at := last.EvaluatedAt
	if last.Mode != "Hold" {
		return PauseRun{Attempt: last.Attempt, Complete: true, LastUnpaused: &at}
	}
	run := PauseRun{Attempt: last.Attempt, Elections: 1, Since: &at, Complete: last.Attempt == 1}
	if prior != nil {
		return run.With(*prior)
	}
	return run
}

// With extends an incomplete run by what is known about the run ending at an earlier or the same attempt, if the two meet.
func (p PauseRun) With(older PauseRun) PauseRun {
	if p.Complete || older.Attempt > p.Attempt || p.Attempt-older.Attempt > p.Elections {
		return p
	}
	newer := p.Attempt - older.Attempt
	if older.Elections == 0 { // older did not pause: the run is complete as it stands
		p.Complete, p.LastUnpaused = older.Complete, older.LastUnpaused
		return p
	}
	older.Attempt, older.Elections = p.Attempt, older.Elections+newer
	return older
}

// One search reads at most pauseLogWindows log windows and the registry's state at pauseStateReads blocks: enough elections for test
// intervals, while for long intervals the endpoint usually has dropped the old state anyway.
const (
	pauseLogWindow  = 10000
	pauseLogWindows = 20
	pauseStateReads = 16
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

// SearchPause extends an incomplete run backwards from block head, one election at a time, until one that did not pause. It keeps what it
// has proven when ctx ends, a read fails or a limit is reached.
func (c *Client) SearchPause(ctx context.Context, election ethcommon.Address, head uint64, run PauseRun) PauseRun {
	if run.Complete || run.Elections == 0 || run.Elections >= run.Attempt {
		return run
	}
	want := run.Attempt - run.Elections
	to, reads := head, 0
	for range pauseLogWindows {
		from := to - min(to, pauseLogWindow-1)
		var logs []electionLog
		if err := c.RPC.CallContext(ctx, &logs, "eth_getLogs", map[string]any{"address": election, "fromBlock": hexutil.Uint64(from),
			"toBlock": hexutil.Uint64(to), "topics": []any{[]ethcommon.Hash{electionOpenedTopic, noCandidateTopic}}}); err != nil {
			return run
		}
		for i := len(logs) - 1; i >= 0; i-- {
			l := logs[i]
			if l.Address != election || len(l.Topics) != 2 || len(l.Data) < 32 {
				return run
			}
			attempt := new(big.Int).SetBytes(l.Data[:32])
			if !attempt.IsUint64() {
				return run
			}
			if attempt.Uint64() > want {
				continue // already counted
			}
			if attempt.Uint64() != want {
				return run // an election is missing from the answer
			}
			if l.Topics[0] == electionOpenedTopic { // a reservation: that election did not pause
				run.Complete = true
				if r, err := c.Result(ctx, election, l.Topics[1]); err == nil {
					run.LastUnpaused = &QualityClock{Progress: r.Progress, UCTime: r.UcTime}
				}
				return run
			}
			// NoCandidate does not say why: read the assessment as it was at that block.
			if reads++; reads > pauseStateReads {
				return run
			}
			a, err := c.assessmentAt(ctx, uint64(l.BlockNumber))
			if err != nil || a == nil || a.Attempt != want {
				return run
			}
			at := a.EvaluatedAt
			if a.Mode != "Hold" {
				run.Complete, run.LastUnpaused = true, &at
				return run
			}
			run.Elections, run.Since = run.Elections+1, &at
			if want--; want == 0 {
				run.Complete = true
				return run
			}
		}
		if from == 0 {
			return run
		}
		to = from - 1
		select {
		case <-ctx.Done():
			return run
		case <-time.After(standingLogPause):
		}
	}
	return run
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
