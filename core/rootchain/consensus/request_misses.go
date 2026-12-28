package consensus

import (
	"log/slog"
	"strconv"
	"time"

	"github.com/unicitynetwork/bft-go-base/types"

	"github.com/unicitynetwork/bft-core/core/logger"
	drctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/monitoring"
)

const (
	// requestMissWarn is how many misses in a row of a shard's requests raise a warning, requestMissWarnEvery the least time between two.
	requestMissWarn      = 3
	requestMissWarnEvery = time.Minute

	missLeftOut      = "left_out"
	missNotCertified = "not_certified"
)

// requestMisses counts, for the operator, the turns of this root as leader that did not get a shard's waiting request certified: it left the
// request out, or proposed it and the shard came back with a request on the same certified round. A certificate of a new shard round ends the
// count, the repeat certificate of a timeout does not. Only ordinary turns count: a proposal with a handoff record, one of the closing epoch's
// last rounds, and one while a shard is frozen leave requests out by design. Nothing here influences a proposal. Owned by the manager loop.
type requestMisses struct {
	shards map[types.PartitionShardID]*requestMiss
	warned time.Time
}

type requestMiss struct {
	partition    types.PartitionID
	shard        types.ShardID
	certified    uint64 // the shard's certified round while the count runs
	bytes        uint64 // the size of the latest request
	missed       uint64 // the size of the latest one that was missed
	leftOut      int
	notCertified int
	proposed     bool // the latest request was proposed, its outcome is not known
}

func (m *requestMiss) total() int { return m.leftOut + m.notCertified }

func (m *requestMiss) labels(more ...string) []string {
	return append([]string{strconv.FormatUint(uint64(m.partition), 10), m.shard.String()}, more...)
}

// shardRound returns the certified round of a shard, false for a shard the root does not hold.
type shardRound func(types.PartitionID, types.ShardID) (uint64, bool)

// noteRequests records what this root did as the leader of an ordinary round with the requests it had: proposed and left out.
func (x *ConsensusManager) noteRequests(now time.Time, certified shardRound, proposed, leftOut []*drctypes.IRChangeReq) {
	for key, m := range x.requestMisses.shards {
		if round, ok := certified(m.partition, m.shard); !ok || round != m.certified {
			x.forgetMisses(key, m)
		}
	}
	for _, req := range leftOut {
		if m := x.noteRequest(certified, req); m != nil {
			m.leftOut++
			x.countMiss(m, missLeftOut)
		}
	}
	for _, req := range proposed {
		if m := x.noteRequest(certified, req); m != nil {
			m.proposed = true
		}
	}
	x.warnOfMisses(now)
}

// noteRequest returns the shard's entry for a request that waits at this root, nil for the request of a timeout. That it waits shows that an
// earlier one of the same certified round, if this root proposed one, was not certified.
func (x *ConsensusManager) noteRequest(certified shardRound, req *drctypes.IRChangeReq) *requestMiss {
	if req == nil || req.CertReason == drctypes.T2Timeout {
		return nil
	}
	key := types.PartitionShardID{PartitionID: req.Partition, ShardID: req.Shard.Key()}
	m := x.requestMisses.shards[key]
	if m == nil {
		round, ok := certified(req.Partition, req.Shard)
		if !ok {
			return nil
		}
		if x.requestMisses.shards == nil {
			x.requestMisses.shards = map[types.PartitionShardID]*requestMiss{}
		}
		m = &requestMiss{partition: req.Partition, shard: req.Shard, certified: round}
		x.requestMisses.shards[key] = m
	}
	if m.proposed {
		m.proposed = false
		m.notCertified++
		x.countMiss(m, missNotCertified) // with the size of the request that was proposed
	}
	if n, err := encodedSize(req); err == nil {
		m.bytes = n
	}
	return m
}

// certifiedShardRound is the shard round this root has committed last, false for a shard it does not hold.
func (x *ConsensusManager) certifiedShardRound(partition types.PartitionID, shard types.ShardID) (uint64, bool) {
	si := x.blockStore().ShardInfo(partition, shard)
	if si == nil || si.IR == nil {
		return 0, false
	}
	return si.IR.RoundNumber, true
}

func (x *ConsensusManager) countMiss(m *requestMiss, reason string) {
	m.missed = m.bytes
	if x.requestMissCnt != nil {
		x.requestMissCnt.WithLabelValues(m.labels(reason)...).Inc()
		x.requestMissBytes.WithLabelValues(m.labels()...).Set(float64(m.missed))
	}
}

func (x *ConsensusManager) forgetMisses(key types.PartitionShardID, m *requestMiss) {
	if x.requestMissBytes != nil {
		x.requestMissBytes.DeleteLabelValues(m.labels()...)
	}
	delete(x.requestMisses.shards, key)
}

// warnOfMisses logs the shard with the most misses, and how many others are over the threshold too.
func (x *ConsensusManager) warnOfMisses(now time.Time) {
	var worst *requestMiss
	shards := 0
	for _, m := range x.requestMisses.shards {
		if m.total() < requestMissWarn {
			continue
		}
		shards++
		if worst == nil || m.total() > worst.total() || m.total() == worst.total() && m.missed > worst.missed {
			worst = m
		}
	}
	if worst == nil || !x.requestMisses.warned.IsZero() && now.Sub(x.requestMisses.warned) < requestMissWarnEvery {
		return
	}
	x.requestMisses.warned = now
	x.log.Warn("a shard's request is repeatedly not certified in this root's turns as leader", logger.Shard(worst.partition, worst.shard),
		slog.Uint64("bytes", worst.missed), slog.Int("leftOut", worst.leftOut), slog.Int("proposedNotCertified", worst.notCertified),
		slog.Int("otherShards", shards-1), monitoring.Event(monitoring.EvRootRequestMissed))
}

// resetRequestMisses starts the counts anew for the next epoch. The time of the last warning stays.
func (x *ConsensusManager) resetRequestMisses() {
	for key, m := range x.requestMisses.shards {
		x.forgetMisses(key, m)
	}
	x.requestMisses.shards = nil
}
