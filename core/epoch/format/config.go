package q3format

import (
	"crypto"
	"crypto/sha256"
	"errors"
	"fmt"

	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/votesig"
	"github.com/unicitynetwork/bft-go-base/types"
)

// ErrConfig is returned for a protocol tuple that is not exactly the one Q3 tuple.
var ErrConfig = errors.New("q3format: invalid protocol configuration")

const (
	configDomain   = "UNICITY_Q3_PROTOCOL_CONFIG"
	configFields   = 9
	maxConfigText  = 32
	ConfigRevision = 2
	// ConfigRevisionUTB endorses final handoffs with vote codec 4.
	ConfigRevisionUTB = 3
	// ConfigRevisionDerived is the revision of a chain whose old committee derives everything a successor epoch is installed with before it commits
	// the handoff, and whose successor is admitted by a quorum of readiness receipts (#1511). It exists only with vote codec 4: the one value selects
	// all these rules together, from the genesis on.
	//
	// It was 4 while the handoff of a registry result took three blocks. One block orders it now (storage/registry_handoff.go), and the two rules
	// would split a network, so the value changed: a binary of either rule refuses the other's network at startup. Texts that speak of the rules of
	// "protocol revision 4" mean the rules this value selects, which are otherwise the same.
	ConfigRevisionDerived = 5
	// ConfigRevisionThreeBlocks is the retired revision whose registry handoffs took three blocks. No tuple of this binary has it.
	ConfigRevisionThreeBlocks = 4
	// QuorumProfileCheckpointConsent is the selector of the amended revision 4: checkpoint commitments in the successor trust-base entries and
	// registry standing consent, one release profile (docs/design/utb-checkpoint-v2.md). It is "-v2" because "-v1" (QuorumProfileConsentOnly) was
	// first given to standing consent alone (#1546), and binaries of that state accept a "-v1" pin and run the rules without checkpoint
	// commitments; an identity is never given a second meaning, so a pre-amendment binary refuses this tuple at startup (#1566).
	QuorumProfileCheckpointConsent = "D3-checkpoint-consent-v2"
	// QuorumProfileGovernedGenesis selects the fresh governed release. Its
	// initial epoch already uses domain-bound signing and reputation v3.
	// The distinct tuple identity prevents reinterpreting a retained genesis.
	QuorumProfileGovernedGenesis = "D3-checkpoint-quality-v1"
	// QuorumProfileConsentOnly is the retired selector of the intermediate revision 4 with standing consent and no checkpoint commitments. No
	// tuple of this binary has it: Validate refuses it, and a pin of it is a pin of no tuple this binary knows.
	QuorumProfileConsentOnly = "D3-checkpoint-consent-v1"
)

// LeaderPolicyLegacy is the leader selection of every epoch that has no Q3 tuple.
const LeaderPolicyLegacy = "legacy"

// LeaderPolicyWeightedV1 is the leader selection of a Q3 epoch: the fixed-epoch weighted proposer-priority selector, reset to
// zero priorities at the epoch's activation round (rootchain/consensus/leader.Weighted).
const LeaderPolicyWeightedV1 = "root-wrr-v1"

// LeaderPolicyReputationV3 pins the full weighted table and parent-based reassignment of silent turns.
const LeaderPolicyReputationV3 = "root-reputation-v3"

// ProtocolConfig is the one immutable protocol tuple a successor root epoch activates: bounded root weights, Q1 signing
// scheme 2 with vote codec 2, the D3 quorum profile, the weighted proposer-priority leader selector, the mirrored EVM request
// policy and unit aggregators. A deployment has one
// protocol and one registry layout, so the tuple names no protocol version to negotiate and no layout to select. Network and
// Genesis are the chain's, not an epoch's.
// There is no independently configurable member: any value other than the Q3 one, and so any partial combination, is invalid.
type ProtocolConfig struct {
	Revision                 uint64
	Network                  uint64
	Genesis                  [32]byte // the trusted root-genesis identity, never the changing epoch-anchor id
	SigningScheme, VoteCodec uint64
	QuorumProfile            string
	LeaderPolicy             string
	EVMRequestPolicy         string
	AggregatorPolicy         string
}

// Q3Config is the single valid tuple for a chain.
func Q3Config(network uint64, genesis [32]byte) ProtocolConfig {
	return ProtocolConfig{Revision: ConfigRevision, Network: network, Genesis: genesis, SigningScheme: 2, VoteCodec: 2,
		QuorumProfile: "D3", LeaderPolicy: LeaderPolicyReputationV3, EVMRequestPolicy: "mirrored-root-v1", AggregatorPolicy: "unit-v1"}
}

// Q3ConfigUTBFinal is the UTB tuple with vote codec 4 (#1493): the successor entry is signed only once the handoff is final (envelope version 4). The
// fresh profile pins the cycle order. Neither order nor endorsement rule changes during the life of a chain.
func Q3ConfigUTBFinal(network uint64, genesis [32]byte) ProtocolConfig {
	c := Q3Config(network, genesis)
	c.Revision, c.VoteCodec = ConfigRevisionUTB, votesig.EnvelopeUTBFinal
	return c
}

// Q3ConfigDerived is the plain tuple of the derived rules, used by internal fixtures.
// Generation manifest and pin resolution use Q3ConfigCheckpointConsent.
func Q3ConfigDerived(network uint64, genesis [32]byte) ProtocolConfig {
	c := Q3ConfigUTBFinal(network, genesis)
	c.Revision = ConfigRevisionDerived
	return c
}

// Q3ConfigCheckpointConsent is the combined checkpoint and standing-consent profile.
func Q3ConfigCheckpointConsent(network uint64, genesis [32]byte) ProtocolConfig {
	c := Q3ConfigDerived(network, genesis)
	c.QuorumProfile = QuorumProfileCheckpointConsent
	return c
}

// Q3ConfigGovernedGenesis is the governed, fresh-genesis profile. It
// retains all checkpoint/standing-consent successor rules.
func Q3ConfigGovernedGenesis(network uint64, genesis [32]byte) ProtocolConfig {
	c := Q3ConfigCheckpointConsent(network, genesis)
	c.QuorumProfile = QuorumProfileGovernedGenesis
	return c
}

func (c ProtocolConfig) GovernedGenesis() bool {
	return c.Derived() && c.QuorumProfile == QuorumProfileGovernedGenesis
}

// ThreeBlocks reports whether id is the identity of a tuple of the retired revision 4 for this chain, so that a node can say what it refuses.
func ThreeBlocks(network uint64, genesis, id [32]byte) bool {
	for _, tuple := range []func(uint64, [32]byte) ProtocolConfig{Q3ConfigDerived, Q3ConfigCheckpointConsent, Q3ConfigGovernedGenesis} {
		c := tuple(network, genesis)
		c.Revision = ConfigRevisionThreeBlocks
		if c.Identity() == id {
			return true
		}
	}
	return false
}

// ConfigOf binds a protocol tuple to a genesis trust base.
func ConfigOf(genesis *types.RootTrustBaseV1, tuple func(network uint64, genesis [32]byte) ProtocolConfig) (ProtocolConfig, error) {
	if genesis == nil {
		return ProtocolConfig{}, fmt.Errorf("%w: no genesis trust base", ErrConfig)
	}
	id, err := genesis.Hash(crypto.SHA256)
	if err != nil {
		return ProtocolConfig{}, errors.Join(ErrConfig, err)
	}
	return tuple(uint64(genesis.NetworkID), [32]byte(id)), nil
}

// UTB reports whether the tuple's epochs use the envelope that carries the signed trust-base endorsement.
func (c ProtocolConfig) UTB() bool {
	return (c.Revision == ConfigRevisionUTB || c.Revision == ConfigRevisionDerived) && c.VoteCodec == votesig.EnvelopeUTBFinal
}

// Derived reports whether the chain runs the rules of ConfigRevisionDerived.
func (c ProtocolConfig) Derived() bool { return c.Revision == ConfigRevisionDerived }

// StandingConsent reports whether the pinned tuple selects registry standing consent.
func (c ProtocolConfig) StandingConsent() bool {
	return c.Derived() && (c.QuorumProfile == QuorumProfileCheckpointConsent || c.GovernedGenesis())
}

// Checkpoint reports whether the pinned tuple is the amended revision 4, whose successor trust-base entries commit to the checkpoint descriptor of the
// handoff (docs/design/utb-checkpoint-v2.md) and not to the body's state summary. It is the same tuple as StandingConsent: the two land as one release
// profile.
func (c ProtocolConfig) Checkpoint() bool { return c.StandingConsent() }

// UTBFinal reports whether the tuple's epochs endorse the successor entry only once the handoff is final (votesig.Config.UTBFinal).
func (c ProtocolConfig) UTBFinal() bool { return c.UTB() }

// Signing is the signing configuration of an epoch of this tuple.
func (c ProtocolConfig) Signing() votesig.Config {
	return votesig.Config{Scheme: c.SigningScheme, Network: c.Network, Genesis: c.Genesis, UTB: c.UTB(), UTBFinal: c.UTBFinal()}
}

// Validate requires an exact match to a supported tuple.
func (c ProtocolConfig) Validate() error {
	if c.Network == 0 || c.Genesis == ([32]byte{}) {
		return fmt.Errorf("%w: network and genesis are required", ErrConfig)
	}
	w := Q3Config(c.Network, c.Genesis)
	switch {
	case c.Revision == ConfigRevisionUTB:
		w = Q3ConfigUTBFinal(c.Network, c.Genesis)
	case c.GovernedGenesis():
		w = Q3ConfigGovernedGenesis(c.Network, c.Genesis)
	case c.StandingConsent():
		w = Q3ConfigCheckpointConsent(c.Network, c.Genesis)
	case c.Revision == ConfigRevisionDerived:
		w = Q3ConfigDerived(c.Network, c.Genesis)
	}
	for _, f := range []struct {
		name      string
		got, want any
	}{{"revision", c.Revision, w.Revision}, {"signingScheme", c.SigningScheme, w.SigningScheme}, {"voteCodec", c.VoteCodec, w.VoteCodec},
		{"quorumProfile", c.QuorumProfile, w.QuorumProfile}, {"leaderPolicy", c.LeaderPolicy, w.LeaderPolicy}, {"evmRequestPolicy", c.EVMRequestPolicy, w.EVMRequestPolicy},
		{"aggregatorPolicy", c.AggregatorPolicy, w.AggregatorPolicy}} {
		if f.got != f.want {
			return fmt.Errorf("%w: %s is %v, want %v", ErrConfig, f.name, f.got, f.want)
		}
	}
	return nil
}

func (c ProtocolConfig) fields() []any {
	return []any{c.Revision, c.Network, c.Genesis[:], c.SigningScheme, c.VoteCodec, c.QuorumProfile, c.LeaderPolicy, c.EVMRequestPolicy,
		c.AggregatorPolicy}
}

// Identity is the hash of the tuple alone; the activation and the readiness receipts name it.
func (c ProtocolConfig) Identity() [32]byte { return sha256.Sum256(enc(configDomain, c.fields())) }

func readConfig(r *reader) (ProtocolConfig, error) {
	f := r.sub(configFields)
	var c ProtocolConfig
	c.Revision, c.Network = f.uint(), f.uint()
	copy(c.Genesis[:], f.bytes(32, 32))
	c.SigningScheme, c.VoteCodec = f.uint(), f.uint()
	c.QuorumProfile, c.LeaderPolicy = f.text(maxConfigText), f.text(maxConfigText)
	c.EVMRequestPolicy, c.AggregatorPolicy = f.text(maxConfigText), f.text(maxConfigText)
	if err := f.done(); err != nil {
		return ProtocolConfig{}, err
	}
	return c, nil
}
