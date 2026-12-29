package certification

import (
	"errors"
	"fmt"
	"math"
	"time"

	"github.com/unicitynetwork/bft-go-base/types"
)

const (
	// MaxPrepareRounds is the largest Prepare window in root rounds.
	MaxPrepareRounds = 120
	// MinFollowerWait and MaxFollowerWait bound FollowerWait.
	MinFollowerWait = 200 * time.Millisecond
	MaxFollowerWait = 5 * time.Second

	// DefaultRootBlockRate is the root block rate that a shard node reserves time with if its configuration has no round length.
	DefaultRootBlockRate = 900 * time.Millisecond

	// minEarlyEnd and voteTimeout bound the root round. They equal consensus.MinTargetBlockInterval and consensus.LocalTimeout.
	minEarlyEnd = 100 * time.Millisecond
	voteTimeout = 3 * time.Second
	// minBlockInterval is also the unit of the EVM block interval, because EVM block times are whole seconds.
	minBlockInterval = time.Second
	// maxPaceMillis keeps every value and the Prepare window within a time.Duration.
	maxPaceMillis = math.MaxInt32
	// clockRateDenominator allows for a clock that is fast by 100 ppm.
	clockRateDenominator = 10_000
	// deliveryAndCollection is reserved for certificate delivery, shard execution and request collection.
	deliveryAndCollection = time.Second
)

// PaceRule names a relation between the timing values. The numbers are those of the shared vectors (testvectors/validator-registry/pace.json)
// and of the registry's own copy of the relations.
type PaceRule uint8

const (
	PaceHolds PaceRule = iota
	// PaceRound: 100 ms <= early end <= root round, and two root rounds are shorter than the vote timeout of 3 s.
	PaceRound
	// PaceInterval: the EVM block interval is a positive number of whole seconds.
	PaceInterval
	// PaceSigning: a request signed after the block interval reaches the roots before T2 (SigningT2).
	PaceSigning
	// PaceFollower: a follower gives up on a silent leader before T2 (FollowerWait).
	PaceFollower
	// PaceWindow: the Prepare window has at most MaxPrepareRounds rounds.
	PaceWindow
	// PaceShard: PaceSigning and PaceFollower for another shard, with its own interval and T2 and the early end of the roots.
	PaceShard
	// PaceStep: PaceSigning and PaceFollower while the roots and the EVM shard are on different sides of a change, and an interval at most
	// three times as long as the other one.
	PaceStep
	// PaceRange: every value is a whole number of milliseconds below 2^31.
	PaceRange
)

// PaceError is a relation that does not hold.
type PaceError struct {
	Rule   PaceRule
	detail string
}

func (e *PaceError) Error() string { return "timing values: " + e.detail }

// BrokenPaceRule is the relation that err names, or PaceHolds if err names none.
func BrokenPaceRule(err error) PaceRule {
	var broken *PaceError
	if errors.As(err, &broken) {
		return broken.Rule
	}
	return PaceHolds
}

func broken(rule PaceRule, format string, args ...any) error {
	return &PaceError{Rule: rule, detail: fmt.Sprintf(format, args...)}
}

// PaceOfMillis is the pace with these values in milliseconds. It refuses only values out of range. Check judges the others.
func PaceOfMillis(rootRound, earlyEnd, blockInterval, t2 uint64) (Pace, error) {
	for _, v := range []uint64{rootRound, earlyEnd, blockInterval, t2} {
		if v > maxPaceMillis {
			return Pace{}, broken(PaceRange, "%d ms is out of range", v)
		}
	}
	ms := func(v uint64) time.Duration { return time.Duration(v) * time.Millisecond } // #nosec G115 -- below 2^31
	return Pace{RootRound: ms(rootRound), EarlyEnd: ms(earlyEnd), T2: ms(t2), BlockInterval: ms(blockInterval), PrepareWindow: prepareWindowBlocks * ms(blockInterval)}, nil
}

// Millis are the values in the order that PaceOfMillis takes them. They are exact for a pace that passes Check.
func (p Pace) Millis() []uint64 {
	out := make([]uint64, 0, 4)
	for _, v := range []time.Duration{p.RootRound, p.EarlyEnd, p.BlockInterval, p.T2} {
		out = append(out, uint64(v/time.Millisecond)) // #nosec G115 -- never negative
	}
	return out
}

// Check requires relations 1 to 5 of a complete set of timing values, in this order.
func (p Pace) Check() error {
	for _, v := range []time.Duration{p.RootRound, p.EarlyEnd, p.BlockInterval, p.T2} {
		if v < 0 || v%time.Millisecond != 0 || v/time.Millisecond > maxPaceMillis {
			return broken(PaceRange, "%s is not a whole number of milliseconds in range", v)
		}
	}
	if p.EarlyEnd < minEarlyEnd || p.EarlyEnd > p.RootRound || p.RootRound >= voteTimeout/2 {
		return broken(PaceRound, "early end %s and root round %s need %s <= early end <= root round < %s", p.EarlyEnd, p.RootRound, minEarlyEnd, voteTimeout/2)
	}
	if p.BlockInterval < minBlockInterval || p.BlockInterval%minBlockInterval != 0 {
		return broken(PaceInterval, "EVM block interval %s is not a positive number of whole seconds", p.BlockInterval)
	}
	if err := checkT2(p.BlockInterval, p.T2, p.T2, p.EarlyEnd, PaceSigning, PaceFollower); err != nil {
		return err
	}
	if p.BlockInterval > MaxPrepareRounds/prepareWindowBlocks*p.RootRound {
		return broken(PaceWindow, "the Prepare window of %d EVM blocks of %s exceeds %d root rounds of %s", prepareWindowBlocks, p.BlockInterval, MaxPrepareRounds, p.RootRound)
	}
	return nil
}

// CheckShard requires relation 6 for the configuration of another shard: its interval and its own T2 fit the early end of p. An interval of zero
// passes. It is not for the EVM shard, whose configuration keeps the genesis values.
func (p Pace) CheckShard(interval, t2 time.Duration) error {
	if interval == 0 {
		return nil
	}
	return checkT2(interval, t2, t2, p.EarlyEnd, PaceShard, PaceShard)
}

// CheckShardStart requires that a node of another shard with this configuration can start. The node checks its T2 with the round length of its own
// configuration, which stays that of the genesis, and without one with a fixed root block rate.
func CheckShardStart(conf *types.PartitionDescriptionRecord) error {
	own, err := PaceOf(conf)
	if err != nil {
		return err
	}
	if own.EarlyEnd == 0 {
		own.EarlyEnd = DefaultRootBlockRate / 2
	}
	return own.CheckShard(own.BlockInterval, own.T2)
}

// CheckStep requires that p can follow from on a running network: relations 1 to 5 for both and relation 7 between them. The roots and the EVM
// shard don't switch at the same moment, so the checks of a shard node must also hold for the old values on one side and the new ones on the
// other. The rule is the same in both directions.
func (p Pace) CheckStep(from Pace) error {
	if err := from.Check(); err != nil {
		return err
	}
	if err := p.Check(); err != nil {
		return err
	}
	for _, mixed := range []struct{ root, shard Pace }{{p, from}, {from, p}} {
		if err := checkT2(mixed.shard.BlockInterval, mixed.shard.T2, mixed.root.T2, mixed.root.EarlyEnd, PaceStep, PaceStep); err != nil {
			return err
		}
		if mixed.shard.BlockInterval > prepareWindowBlocks*mixed.root.BlockInterval {
			return broken(PaceStep, "EVM block intervals %s and %s differ by more than a factor of %d", mixed.shard.BlockInterval, mixed.root.BlockInterval, prepareWindowBlocks)
		}
	}
	return nil
}

// checkT2 makes the two checks of T2 for a shard node that uses interval and shardT2, while the roots apply rootT2 and earlyEnd.
func checkT2(interval, shardT2, rootT2, earlyEnd time.Duration, signing, follower PaceRule) error {
	need, err := SigningT2(interval, interval, 2*earlyEnd)
	if err != nil {
		return broken(signing, "%s", err)
	}
	if need > rootT2 {
		return broken(signing, "a block interval of %s with an early end of %s needs a T2 of at least %s to sign in time, not %s", interval, earlyEnd, need, rootT2)
	}
	if need, err = FollowerT2(interval, shardT2, 2*earlyEnd); err != nil {
		return broken(follower, "%s", err)
	}
	if need > rootT2 {
		return broken(follower, "a block interval of %s with a wait of %s for a silent leader and an early end of %s needs a T2 of at least %s, not %s", interval, FollowerWait(shardT2), earlyEnd, need, rootT2)
	}
	return nil
}

// SigningWait is how long a validator waits after a certified block before it signs the next one: the interval and a margin for a clock that runs
// fast by 100 ppm.
func SigningWait(interval time.Duration) (time.Duration, error) {
	if interval < 0 {
		return 0, fmt.Errorf("%s must be nonnegative", MinCertifiedBlockIntervalParam)
	}
	margin := interval / clockRateDenominator
	if interval%clockRateDenominator != 0 {
		margin++
	}
	if interval > math.MaxInt64-margin {
		return 0, fmt.Errorf("%s is too large", MinCertifiedBlockIntervalParam)
	}
	return interval + margin, nil
}

// SigningT2 is the least T2 under which a request signed at interval, by a node that builds at buildInterval, reaches the roots in time. It
// reserves two periods of rootBlockRate and a second for delivery, execution and collection.
func SigningT2(interval, buildInterval, rootBlockRate time.Duration) (time.Duration, error) {
	wait, err := SigningWait(interval)
	if err != nil {
		return 0, err
	}
	if rootBlockRate <= 0 || rootBlockRate > (math.MaxInt64-deliveryAndCollection)/2 {
		return 0, fmt.Errorf("%s requires a valid root block rate, got %s", MinCertifiedBlockIntervalParam, rootBlockRate)
	}
	reserved := 2*rootBlockRate + deliveryAndCollection
	wait = max(wait, buildInterval)
	if wait > math.MaxInt64-reserved {
		return 0, fmt.Errorf("%s is too large", MinCertifiedBlockIntervalParam)
	}
	return wait + reserved, nil
}

// FollowerT2 is the least T2 of the roots under which a validator with shardT2 gives up on a silent leader in time. No request reaches the roots
// during the interval, and then the validator waits. One period of rootBlockRate is reserved.
func FollowerT2(interval, shardT2, rootBlockRate time.Duration) (time.Duration, error) {
	rest := FollowerWait(shardT2) + rootBlockRate
	if interval < 0 || rootBlockRate < 0 || rest < 0 || interval > math.MaxInt64-rest {
		return 0, fmt.Errorf("block interval %s or root block rate %s is out of range", interval, rootBlockRate)
	}
	return interval + rest, nil
}

// FollowerWait is how long a validator waits for the block of a silent leader: half of T2 within its bounds.
func FollowerWait(t2 time.Duration) time.Duration {
	if t2 <= 0 {
		return MaxFollowerWait
	}
	return min(max(t2/2, MinFollowerWait), MaxFollowerWait)
}
