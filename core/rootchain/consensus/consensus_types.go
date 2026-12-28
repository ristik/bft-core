package consensus

import (
	"context"
	"crypto"
	"errors"
	"fmt"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"
	basetypes "github.com/unicitynetwork/bft-go-base/types"

	"github.com/unicitynetwork/bft-core/core/epoch/format"
	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	drctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/core/rootevidence"
	"github.com/unicitynetwork/bft-core/core/trustbase/history"
	"github.com/unicitynetwork/bft-core/core/trustbase/store"
)

const (
	// BlockRate is two root rounds in milliseconds on a network whose genesis configuration sets no round length.
	BlockRate = 900
	// NewNetworkRootRound is the root round length the tools write into the genesis configuration of a new network.
	NewNetworkRootRound = 800 * time.Millisecond
	// LocalTimeout is the initial pacemaker deadline in milliseconds for every root profile.
	LocalTimeout  = drctypes.DefaultRoundTimeoutMillis
	HashAlgorithm = crypto.SHA256
	// MaxClockSkew is the live-voting tolerance for UC seal time.
	MaxClockSkew = drctypes.MaxClockSkewSeconds * time.Second
)

type (
	// Parameters configure a root manager. The pacemaker deadline is local to the build.
	// Neither the signed genesis nor block validation carries a wall-clock timeout.
	Parameters struct {
		// BlockRate is two root rounds. The manager takes it from the genesis configuration when that sets the round length
		// (storage.NetworkRootRoundLength).
		BlockRate             time.Duration
		LocalTimeout          time.Duration
		ConsensusThreshold    uint32
		HashAlgorithm         crypto.Hash
		NetworkProfileVersion uint64 // 1 is the legacy root profile; 2 enables handoff
	}
	// Optional are common optional parameters for consensus managers
	Optional struct {
		Params           *Parameters
		FrontierSampler  *FrontierSamplerConfig
		FrontierSigning  bool
		RecoveryProfile2 bool
		RecoveryHistory  *trusthistorystore.Store
		Q3               Q3Authority
		Witnesses        WitnessFetcher
		// UTBPrevious gives the finalized signed trust-base entry of an epoch (the predecessor of the entry a handoff of that epoch produces).
		// Set, the manager endorses the successor entry in the committing votes of epochs configured with votesig.Config.UTB and refuses a
		// certificate of such an epoch whose endorsement is not the one its executed state implies.
		UTBPrevious func(epoch uint64) (*basetypes.RootTrustBaseV2, error)
		// UTBStore is the permanent store of finalized signed entries. Set, it backs UTBPrevious, receives the endorsed entry of every committing
		// certificate before the commit is applied, and is where the installers append the entry of the epoch they install.
		UTBStore *utbstore.Store
		// Evidence is the evidence service's ingress tap: every decoded root vote is offered to it before any filter of onVoteMsg.
		Evidence *rootevidence.Observer
		// EpochSwitch, set, makes a member that stays in the committee switch into a committed Q3 activation in process (#1086).
		EpochSwitch EpochSwitch
		// TargetBlockInterval is this node's local, non-consensus target round length (VR design section 5.7, --target-block-interval).
		// It feeds only the pacemaker's minRoundLen: a round that would otherwise be faster waits for it, a slower round gets nothing
		// added. Unset (no WithTargetBlockInterval) keeps the network's round length; a set value, zero included, is validated.
		// Validity, voting, timeouts and replay never read it.
		TargetBlockInterval    time.Duration
		TargetBlockIntervalSet bool
		// VRAutoRecoveryAfter is the generation's T_ack (design exactk-auto-recovery v2.1 section 6): the canonical root progress after the pending
		// primary's H from which this root, on a VR chain, plans the exact recovery to K itself and endorses a committed recovery Prepare without its
		// operator. Zero turns the automation off; the operator's early request (`root handoff propose --vr-recovery`) works either way. A policy
		// value only: validity, voting, replay and the protocol tuple never read it.
		VRAutoRecoveryAfter uint64
		// Custody, set, is the signer custody of a checkpoint-started root (WithCheckpointCustody): the root signs only through its voting
		// gate. Without it a checkpoint-started root follows and signs nothing.
		Custody *CheckpointCustody
		// SigningRefusal, set, is asked before every signature this manager releases, whatever signs it and whatever the signature is for
		// (#1611): an error refuses it. It is the durable signing-conflict fence of the operator's record, and it is asked on the same path as
		// the switch fence, so a retransmitted timeout, an installation, a resume and a forwarded request are all behind it.
		SigningRefusal func(epoch uint64) error
	}

	Option func(c *Optional)
)

// shortRootRound is the least duration of a root round in which a shard request waits: 500 ms of 800. Two seconds to a certificate need it
// this short, and the votes of distant members need it this long. It holds for the ordinary rounds of a root that keeps the network's pace.
// There are two exceptions: --target-block-interval replaces the pace of one root for tests, and a certificate that follows from a timeout
// starts the next round at once, as DiemBFT requires.
func shortRootRound(length time.Duration) time.Duration { return length * 5 / 8 }

// ValidateRootRoundLength checks a root round length that a configuration sets, as a root does when it starts: a network can't run with another.
func ValidateRootRoundLength(length, localTimeout time.Duration) error {
	if err := ValidateTargetBlockInterval(length, localTimeout); err != nil {
		return fmt.Errorf("root round length of the genesis configuration: %w", err)
	}
	return nil
}

// ShardRootBlockRate is the root cadence the shard-side checks of T2 reserve time with: two rounds in which a shard request waits.
func ShardRootBlockRate(conf *basetypes.PartitionDescriptionRecord) (time.Duration, error) {
	length, err := certification.ConfiguredRootRoundLength(conf)
	if err != nil {
		return 0, err
	}
	if length != 0 {
		return 2 * shortRootRound(length), nil
	}
	return BlockRate * time.Millisecond, nil
}

func NewConsensusParams() *Parameters {
	return &Parameters{
		BlockRate:     time.Duration(BlockRate) * time.Millisecond,
		LocalTimeout:  time.Duration(LocalTimeout) * time.Millisecond,
		HashAlgorithm: HashAlgorithm,
	}
}

// Recovery and asynchronous prefetch have no current round deadline.
const outsideRoundFetchBudget = 5 * time.Second

// witnessFetchBudget bounds live fetches by half the current round timeout.
func (x *ConsensusManager) witnessFetchBudget() time.Duration {
	if x.pacemaker != nil {
		return x.pacemaker.roundTimeout() / 2
	}
	if x.params != nil && x.params.LocalTimeout > 0 {
		return x.params.LocalTimeout / 2
	}
	return LocalTimeout * time.Millisecond / 2
}

// Target block interval bounds (VR design section 5.7): at least 100 ms, and strictly below LocalTimeout/2.
const (
	MinTargetBlockInterval = 100 * time.Millisecond
)

// ErrTargetBlockInterval refuses a target block interval outside its bounds, before any pacemaker is built.
var ErrTargetBlockInterval = errors.New("invalid target block interval")

// ValidateTargetBlockInterval is the entry check of --target-block-interval: >= 100 ms and strictly < localTimeout/2.
func ValidateTargetBlockInterval(target, localTimeout time.Duration) error {
	if target < MinTargetBlockInterval || target >= localTimeout/2 {
		return fmt.Errorf("%w: %s must be at least %s and below LocalTimeout/2 = %s", ErrTargetBlockInterval, target, MinTargetBlockInterval, localTimeout/2)
	}
	return nil
}

// WithTargetBlockInterval sets this node's local target round length (see Optional.TargetBlockInterval).
func WithTargetBlockInterval(target time.Duration) Option {
	return func(c *Optional) { c.TargetBlockInterval, c.TargetBlockIntervalSet = target, true }
}

// Trial values of T_ack (design exactk-auto-recovery v2.1 section 6), to be settled from measured healthy H-to-acknowledgement progress:
// DefaultVRRecoveryAfter (10 to 16 minutes with root rounds of 500 to 800 ms) for 10 s EVM blocks, TestnetVRRecoveryAfter (2 to 3 minutes) for
// 1 s EVM blocks.
const (
	DefaultVRRecoveryAfter uint64 = 1200
	TestnetVRRecoveryAfter uint64 = 240
)

// WithVRAutoRecovery sets the generation's T_ack in canonical progress units (see Optional.VRAutoRecoveryAfter); 0 turns the automation off.
func WithVRAutoRecovery(after uint64) Option {
	return func(c *Optional) { c.VRAutoRecoveryAfter = after }
}

func WithConsensusParams(params Parameters) Option {
	return func(c *Optional) {
		c.Params = &params
	}
}

// WithFrontierSampler opts into the local, unsigned diagnostic sampler.
func WithFrontierSampler(config FrontierSamplerConfig) Option {
	return func(c *Optional) { c.FrontierSampler = &config }
}

// WithFrontierSigning opts into root-signed frontier responses. It requires
// WithFrontierSampler and does not register a transport or production caller.
func WithFrontierSigning() Option {
	return func(c *Optional) { c.FrontierSigning = true }
}

// WithRecoveryProfile2 enables per-certificate historical LastCR verification.
func WithRecoveryProfile2(history *trusthistorystore.Store) Option {
	return func(c *Optional) { c.RecoveryProfile2, c.RecoveryHistory = true, history }
}

// WithUTBPrevious wires the signed trust-base entry (UTB) endorsement: previous returns the finalized entry of an epoch.
func WithUTBPrevious(previous func(epoch uint64) (*basetypes.RootTrustBaseV2, error)) Option {
	return func(c *Optional) { c.UTBPrevious = previous }
}

// WithUTBStore wires the permanent entry store: the finalized entries are read from it, and every committing certificate's endorsed entry and every
// installed epoch's entry is appended to it before the commit or the install is visible.
func WithUTBStore(store *utbstore.Store) Option {
	return func(c *Optional) { c.UTBStore = store }
}

// WithEvidenceObserver wires the evidence service's ingress tap (S3). It only observes: the vote is offered, never changed or admitted, and the
// observer's failures do not reach consensus.
func WithEvidenceObserver(o *rootevidence.Observer) Option {
	return func(c *Optional) { c.Evidence = o }
}

// Q3Authority is the verified Q3 history the manager reads: the signer admission of every epoch (the safety module takes it as
// its activation gate) and the verified entry of an activated epoch (q3active.Runtime). It is what lets a restart across an
// activation recover an epoch anchor whose lineage is a V3 body the V1/V2 recovery history does not hold.
type Q3Authority interface {
	ActivationGate
	Activated(epoch uint64) (q3format.Entry, bool)
	// Lineage is the recovery history a StateMsg is verified against: the base's record for the genesis epoch and the verified
	// history's own exact-weight projection for an activated one.
	Lineage(base abdrc.HistoricalTrustBases) abdrc.HistoricalTrustBases
	// FreezeRules is the V3 rule set the old committee applies when it endorses and orders the Freeze of a V3 successor.
	FreezeRules() storage.V3FreezeRules
	// ProtocolConfig is the protocol tuple a V3 body this chain plans carries: its network and root genesis from the verified history.
	ProtocolConfig() (q3format.ProtocolConfig, error)
}

// WithQ3 gives the manager the verified Q3 history. Without it nothing changes.
func WithQ3(a Q3Authority) Option {
	return func(c *Optional) { c.Q3 = a }
}

// WitnessFetcher retrieves a control witness of at most maxBytes by its SHA-256 from the given peers, in order. A returned witness has been checked against
// the hash.
type WitnessFetcher func(ctx context.Context, hash [32]byte, peers []peer.ID, maxBytes int) ([]byte, error)

// WithWitnessFetcher lets the manager fetch the witnesses of a block's controls from the other root nodes before it executes the block.
// Without it a block whose witnesses are not already retained is refused as unavailable.
func WithWitnessFetcher(f WitnessFetcher) Option {
	return func(c *Optional) { c.Witnesses = f }
}

func LoadConf(opts []Option) (*Optional, error) {
	conf := &Optional{}
	for _, opt := range opts {
		if opt == nil {
			continue
		}
		opt(conf)
	}

	if conf.Params == nil {
		conf.Params = NewConsensusParams()
	}

	return conf, nil
}
