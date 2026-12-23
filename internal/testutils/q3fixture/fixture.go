// Package q3fixture builds one committed Q3 activation for tests: a unit genesis committee of four, its commit of a root-only
// handoff to a coupled V3 committee with chosen weights (three retained members and one new), the proof envelope the history
// verifies, the native recovery checkpoint the root installs its anchor from, and the readiness receipts of every successor member.
package q3fixture

import (
	"bytes"
	"crypto"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/continuity"
	"github.com/unicitynetwork/bft-core/core/epoch/format"
	rootregistry "github.com/unicitynetwork/bft-core/core/epoch/rules/registry"
	epochtrust "github.com/unicitynetwork/bft-core/core/epoch/trust"
	"github.com/unicitynetwork/bft-core/core/handoff"
	assignment "github.com/unicitynetwork/bft-core/core/handoff/assignment"
	handoffstate "github.com/unicitynetwork/bft-core/core/handoff/state"
	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	"github.com/unicitynetwork/bft-core/core/quorumweight"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/votesig"
	"github.com/unicitynetwork/bft-core/core/rootchain/testutils"
	"github.com/unicitynetwork/bft-core/core/trustbase"
	"github.com/unicitynetwork/bft-core/core/trustbase/checkpoint"
	"github.com/unicitynetwork/bft-core/internal/testutils/identityfix"
	"github.com/unicitynetwork/bft-core/internal/testutils/nodeid"
	testtrustbase "github.com/unicitynetwork/bft-core/internal/testutils/trustbase"
	abcrypto "github.com/unicitynetwork/bft-go-base/crypto"
	"github.com/unicitynetwork/bft-go-base/types"
	"github.com/unicitynetwork/bft-go-base/types/hex"
)

// PartitionID and the empty shard are the EVM shard of the fixture's checkpoint.
const (
	PartitionID types.PartitionID = 0x00FF0001
	Network                       = 5
	attempt                       = 0
)

// Options shape the fixture. The zero value is the 6,1,1,1 activation at A*=7 with the old commit sealed at round 4.
type Options struct {
	// EVMT2 is the EVM shard's T2 timeout; zero keeps the fixture's 2.5 s. A test that needs a recovery path to finish well before a T2 repeat is eligible widens it.
	EVMT2 time.Duration
	// UTB makes the activation's protocol tuple the envelope-version-3 one (q3format.Q3ConfigUTB).
	UTB bool
	// UTBFinal is UTB with the final-handoff endorsement rule (q3format.Q3ConfigUTBFinal): the proof carries the endorsement in a second certificate.
	UTBFinal bool
	// Derived is UTBFinal with protocol revision 4 (q3format.Q3ConfigDerived).
	Derived bool
	// Checkpoint is Derived with the amended revision-4 tuple (q3format.Q3ConfigCheckpointConsent): the successor entry commits to the checkpoint
	// descriptor of the handoff's state.
	Checkpoint bool
	// Governed selects a weighted genesis and the governed standing-consent profile. A handoff After a governed one is governed too: its
	// incumbents are the acknowledged committee of that one, with the bindings it was elected with.
	Governed bool
	// Departed is the reason a Governed result gives for the seat it drops (zero: poor service).
	Departed continuity.Departure
	// Commitment, on a Checkpoint chain, is the state commitment the old committee endorses in place of the descriptor's hash: a correctly endorsed
	// entry that a history accepts unopened and that does not open to the state at H.
	Commitment []byte
	// CommitLeaf, on a Checkpoint chain, is the 1-based index of the ExtraShards entry whose leaf the endorsed commitment opens to in place of the
	// EVM shard's (a negative fixture; the shard must present the frozen parent).
	CommitLeaf      int
	Weights         []uint64 // successor weights in member order; four members or more
	Age             uint64   // how long ago the old committee committed the handoff, in seconds
	WeightsByNodeID bool     // assign Weights in canonical NodeID order instead of fixture order
	CommitSealRound uint64   // the old committee's commit round (>= the ordered round 4)
	SignedBy        int      // how many old members sign; defaults to three or the same-size genesis's unit threshold
	// After appends an activation to the given fixture's chain: its weighted committee commits this fixture's successor body
	// under scheme 2. The
	// old committee signs with its first SignedBy members in member order (default 2: the heavy member and one light one, weight 7
	// of 9). By default the commit and activation are eight rounds after the predecessor's.
	After *Fixture
	// Frozen is the frozen EVM parent the checkpoint and the evidence name; default 32 bytes of 5.
	Frozen []byte
	// CertifiedBlock gives the frozen parent's record a positive shard round and a time, as every certified EVM block's has, so that its certificate
	// authenticates as an observation. A Checkpoint chain always has it.
	CertifiedBlock bool
	// Chain makes this another activation of the same chain as the given fixture: the same genesis and old committee, so that the
	// proofs of both authenticate under the same old keys and differ only in what the options change (the weights, say).
	Chain *Fixture
	// Assignment makes the handoff coupled: the committed candidate carries a successor EVM assignment whose validators mirror the
	// root weights, with proofs of possession and the root-to-EVM bindings. The activation is then the one the install of a
	// candidate-bearing handoff takes: the manager installs it only with the committed candidate (ErrQ3Candidate otherwise), and the
	// request history serves its weighted context.
	Assignment bool
	// CandidateRootWeights are the weights the candidate states for the successor root committee (in node-id order) when they are not
	// the body's, and EVMWeights the EVM validators' weights when they do not mirror the candidate's root weights (a coupling
	// violation). Each defaults to what the other states.
	CandidateRootWeights []uint64
	EVMWeights           []uint64
	// MutateCandidate edits the candidate before its digest is bound, so that the chain of hashes stays consistent and only the
	// edited property is wrong.
	MutateCandidate func(*assignment.Candidate)
	// ShardState and Installed supply the authenticated state and configuration for a successive coupled handoff.
	ShardState *storage.ShardInfo
	Installed  *types.PartitionDescriptionRecord
	// InstalledIdentities are the staking identities of Installed, when they are not those After's candidate names.
	InstalledIdentities []assignment.Identity
	// Recovery makes this handoff the recovery of the unacknowledged primary After: the candidate is evmassign.DeriveRecovery of that
	// primary (exactly K, no fresh proofs), the root committee is K's (the committee After replaced) and Installed must be the
	// primary's configuration. The only replacement of a committed primary.
	Recovery bool
	// WithRecoveryReceipts makes a recovery carry a full receipt set anyway (a negative fixture: the exemption carries none).
	WithRecoveryReceipts bool
	// Params are extra partition parameters of the genesis configuration (the continuity budget, say).
	Params map[string]string
	// ExtraShards adds other shards to the certified state, each with its own validators. They take no part in the handoff: they are the
	// load of a root that serves more than the EVM shard.
	ExtraShards []ExtraShard
	// LastLinkOnly keeps only this fixture's own link in its envelope (a chain longer than an envelope may carry, extended link by link
	// through Runtime.BundleFor).
	LastLinkOnly bool
	// SourceState is the P85 source state (rootrecords.State bytes) the old checkpoint's control commits, so that installing the checkpoint
	// needs the record log it names (storage.BlockStore.SetRecordFetcher); default none.
	SourceState []byte
	// ControlVR is the VR root state the old checkpoint's control commits (evmroot.ControlState.VR): a chain in VR mode, whose activation
	// schedule a startup fence reads from the checkpoint; default none.
	ControlVR []byte
	// PeerEVM gives every EVM validator of the successor a real peer identity, as the production ingress subscribes a request's sender by its
	// node id; otherwise a replaced member is named evm-N, which only a harness calling the manager directly can use.
	PeerEVM bool
	// NoJoiner keeps every old member in the successor and adds none: a re-weighting of the same committee (bft-core#1086: the default
	// in-process switch, which a successor with a joiner does not take).
	NoJoiner bool
	// SameCommitteeGenesis starts with a unit-weight committee of len(Weights)
	// and retains all of its bindings. Use it for large steady committee tests.
	SameCommitteeGenesis bool
	// DeterministicSeed makes every key and node this fixture creates derive from this base instead of fresh random ones: the
	// configurations, bodies, records and QCs are then the same on every run, so a committed golden vector may hold their ids. Zero
	// keeps the random keys of an ordinary test.
	DeterministicSeed uint64
	// Registry makes a coupled handoff a validator-registry one (VT-06d/e): the committed candidate is the candidate v6 of the same
	// fields with these RegistryChanges (verdicts as given) and a VR result id, and its digest is what the body binds. It is called with
	// the fixture's extra shard configurations, so a change can name them. The link then carries no preimage (the history's readiness
	// check decodes the evmassign candidate only); the bundle carries the v6 bytes.
	Registry func(extra []*types.PartitionDescriptionRecord) []rootregistry.RegistryChange
	// V6 commits the coupled primary as a validator-registry candidate v6 (vrschema), the bytes a VR chain's body binds: the same fields,
	// a SourceRef and no registry changes. Its digest, not its v5 view's, is the one every reader must hash (VT-05b, #1159).
	V6 bool
}

// ExtraShard is a shard besides the EVM shard. A zero T2Timeout takes the EVM shard's.
type ExtraShard struct {
	Partition  types.PartitionID
	Shard      types.ShardID
	Validators int
	T2Timeout  time.Duration
	Params     map[string]string
	// TypeID is the shard's partition type; zero keeps 8.
	TypeID types.PartitionTypeID
	// Presents gives the shard a certified input record of the frozen parent's block hash, as any partition's record may name the same 32 bytes.
	Presents bool
}

// Fixture is one activation and everything that authenticates it.
type Fixture struct {
	// UTB says the chain is a UTB chain: its genesis epoch is a UTB epoch, every activation carries the UTB tuple and every old commit proof is endorsed.
	UTB bool
	// UTBFinal says it is a chain of the final-handoff endorsement rule (with UTB).
	UTBFinal bool
	// Derived is UTBFinal with protocol revision 4 (q3format.Q3ConfigDerived).
	Derived bool
	// Checkpoint is Derived with the amended revision-4 tuple (q3format.Q3ConfigCheckpointConsent).
	Checkpoint      bool
	Governed        bool
	Old             *types.RootTrustBaseV1
	Genesis         [32]byte
	OldNodes        []*testutils.TestNode
	NewNodes        []*testutils.TestNode // the successor committee in member order: the first three are old members
	Members         epochtrust.WeightSet
	Body            q3format.BodyV3
	Evidence        q3format.Evidence
	Receipts        []q3format.Receipt
	FreezeCompanion []byte // the witness named by a revision-4 checkpoint
	Proof           handoff.OldCommitProof
	ProofBytes      []byte
	Link            q3format.Link
	Envelope        q3format.Envelope
	EnvelopeBytes   []byte
	Snapshot        *abdrc.CommittedBlock
	ShardConf       *types.PartitionDescriptionRecord
	ExtraConfs      []*types.PartitionDescriptionRecord
	ExtraSigners    map[string]abcrypto.Signer     // the validators of ExtraConfs by node id
	ShardNodes      map[string]*testutils.TestNode // the shard validators with a real peer identity by node id, for a harness on a real transport
	Claim           q3format.Claim
	Candidate       []byte                            // the committed candidate preimage, with Options.Assignment
	Successor       *types.PartitionDescriptionRecord // the EVM assignment it activates (before the activation round is set)
	FrozenParent    []byte
	CommitSealRound uint64
	// OldEpoch and OldSigning are the epoch whose committee commits this handoff and its signing configuration (CertifyBlock signs under them).
	OldEpoch       uint64
	OldSigning     votesig.Config
	EVMSigners     map[string]abcrypto.Signer
	Identities     []assignment.Identity     // the successor's frozen identity records
	Incumbent      []assignment.Identity     // the fabricated last acknowledged committee (K)
	BaseAssignment [32]byte                  // its assignment hash
	Authorization  *assignment.Authorization // the recovery authorization the candidate carries
	Prev           *Fixture                  // the first activation this one follows, with Options.After
	History        *q3format.History         // the verified history through this activation, when it is a valid one
	GenesisEVM     []*testutils.TestNode     // the EVM validators of the genesis configuration (K's EVM members, which the primary keeps three of)

	// seed is Options.DeterministicSeed and then the last seed handed out; zero means random key material.
	seed uint64
}

// nextSeed hands out the next deterministic seed, or zero for random key material.
func (f *Fixture) nextSeed() uint64 {
	if f.seed == 0 {
		return 0
	}
	f.seed++
	return f.seed
}

// newNode is testutils.NewTestNode, or a seeded node when the fixture is deterministic.
func (f *Fixture) newNode(t *testing.T) *testutils.TestNode {
	t.Helper()
	if s := f.nextSeed(); s != 0 {
		return testutils.NewSeededTestNode(t, s)
	}
	return testutils.NewTestNode(t)
}

// newNodes is testutils.CreateTestNodes, or seeded nodes when the fixture is deterministic.
func (f *Fixture) newNodes(t *testing.T, n int) ([]*testutils.TestNode, []*types.NodeInfo) {
	t.Helper()
	if f.seed == 0 {
		return testutils.CreateTestNodes(t, n)
	}
	nodes := make([]*testutils.TestNode, 0, n)
	infos := make([]*types.NodeInfo, 0, n)
	for i := 0; i < n; i++ {
		node := f.newNode(t)
		nodes = append(nodes, node)
		infos = append(infos, node.NodeInfo(t))
	}
	return nodes, infos
}

// newSigner is a fresh secp256k1 signer, or the seeded one when the fixture is deterministic.
func (f *Fixture) newSigner(t *testing.T) abcrypto.Signer {
	t.Helper()
	s := f.nextSeed()
	var (
		signer abcrypto.Signer
		err    error
	)
	if s == 0 {
		signer, err = abcrypto.NewInMemorySecp256K1Signer()
	} else {
		priv := make([]byte, 32)
		binary.BigEndian.PutUint64(priv[24:], s)
		signer, err = abcrypto.NewInMemorySecp256K1SignerFromKey(priv)
	}
	require.NoError(t, err)
	return signer
}

// Signers maps node id to signer for a committee.
func Signers(nodes []*testutils.TestNode) map[string]abcrypto.Signer {
	out := make(map[string]abcrypto.Signer, len(nodes))
	for _, n := range nodes {
		out[n.PeerConf.ID.String()] = n.Signer
	}
	return out
}

// NewHistory is a fresh history from the chain's genesis, a UTB one when the chain is.
func (f *Fixture) NewHistory(t *testing.T) *q3format.History {
	t.Helper()
	h, err := q3format.NewHistoryWithProtocol(f.Old, f.Protocol())
	require.NoError(t, err)
	return h
}

// Protocol is the chain's pinned protocol tuple.
func (f *Fixture) Protocol() q3format.ProtocolConfig {
	switch {
	case f.Governed:
		return q3format.Q3ConfigGovernedGenesis(Network, f.Genesis)
	case f.Checkpoint:
		return q3format.Q3ConfigCheckpointConsent(Network, f.Genesis)
	case f.Derived:
		return q3format.Q3ConfigDerived(Network, f.Genesis)
	case f.UTBFinal:
		return q3format.Q3ConfigUTBFinal(Network, f.Genesis)
	case f.UTB:
		return q3format.Q3ConfigUTB(Network, f.Genesis)
	}
	return q3format.Q3Config(Network, f.Genesis)
}

// certify is the old committee's certificate of an empty block of the handoff's state in the round, which commits the round before it.
func (f *Fixture) certify(t *testing.T, cfg votesig.Config, epoch, round uint64, signedBy int, stamp uint64, root []byte) *rctypes.QuorumCert {
	t.Helper()
	vote := &rctypes.RoundInfo{Version: 1, RoundNumber: round, ParentRoundNumber: round - 1, Epoch: epoch, Timestamp: stamp, CurrentRootHash: root}
	seal := &types.UnicitySeal{Version: 1, NetworkID: Network, RootChainRoundNumber: round - 1, Epoch: epoch, Timestamp: stamp, Hash: root}
	qc := &rctypes.QuorumCert{VoteInfo: vote, LedgerCommitInfo: seal, Signatures: map[string]hex.Bytes{}}
	if cfg.Scheme == votesig.SchemeDomainBound {
		vote.Timestamp = 0 // a scheme 2 vote info carries no timestamp
		vi := votesig.VoteInfo{Epoch: vote.Epoch, Round: vote.RoundNumber, Parent: vote.ParentRoundNumber}
		copy(vi.Exec[:], vote.CurrentRootHash)
		vh, err := cfg.VoteInfoHash(vi)
		require.NoError(t, err)
		seal.PreviousHash = vh[:]
		pv, sealBytes, _, err := rctypes.DomainBoundStatement(cfg, vote, seal, true)
		require.NoError(t, err)
		qc.Scheme, qc.SealSignatures = votesig.SchemeDomainBound, map[string]hex.Bytes{}
		for _, n := range f.OldNodes[:signedBy] {
			id := n.PeerConf.ID.String()
			qc.Signatures[id], err = n.Signer.SignBytes(pv)
			require.NoError(t, err)
			qc.SealSignatures[id], err = n.Signer.SignBytes(sealBytes)
			require.NoError(t, err)
		}
		return qc
	}
	voteHash, err := vote.Hash(crypto.SHA256)
	require.NoError(t, err)
	seal.PreviousHash = voteHash
	message, err := seal.SigBytes()
	require.NoError(t, err)
	for _, n := range f.OldNodes[:signedBy] {
		qc.Signatures[n.PeerConf.ID.String()], err = n.Signer.SignBytes(message)
		require.NoError(t, err)
	}
	return qc
}

// CertifyBlock is the old committee's certificate (every member signing) of a block of its epoch at round, with the parent round, time and
// execution root given: the certificate a duty replay observation of that block carries. Unlike certify it signs the block's time under
// either scheme, as live votes do.
func (f *Fixture) CertifyBlock(t *testing.T, round, parent, stamp uint64, root []byte) *rctypes.QuorumCert {
	t.Helper()
	return f.signBlock(t, &rctypes.RoundInfo{Version: 1, RoundNumber: round, ParentRoundNumber: parent, Epoch: f.OldEpoch, Timestamp: stamp, CurrentRootHash: root},
		&types.UnicitySeal{Version: 1})
}

// signBlock is the certificate of the vote by every member of the old committee. A seal that names a root round makes it a commit certificate.
func (f *Fixture) signBlock(t *testing.T, vote *rctypes.RoundInfo, seal *types.UnicitySeal) *rctypes.QuorumCert {
	t.Helper()
	committing := seal.RootChainRoundNumber != 0
	qc := &rctypes.QuorumCert{VoteInfo: vote, LedgerCommitInfo: seal, Signatures: map[string]hex.Bytes{}}
	switch {
	case f.UTBFinal:
		qc.Envelope = votesig.EnvelopeUTBFinal
	case f.UTB:
		qc.Envelope = votesig.EnvelopeUTB
	}
	if f.OldSigning.Scheme == votesig.SchemeDomainBound {
		vi := votesig.VoteInfo{Epoch: vote.Epoch, Round: vote.RoundNumber, Parent: vote.ParentRoundNumber, Timestamp: vote.Timestamp}
		copy(vi.Exec[:], vote.CurrentRootHash)
		vh, err := f.OldSigning.VoteInfoHash(vi)
		require.NoError(t, err)
		seal.PreviousHash = vh[:]
		pv, sealBytes, _, err := rctypes.DomainBoundStatement(f.OldSigning, vote, seal, committing)
		require.NoError(t, err)
		qc.Scheme = votesig.SchemeDomainBound
		if committing {
			qc.SealSignatures = map[string]hex.Bytes{}
		}
		for _, n := range f.OldNodes {
			id := n.PeerConf.ID.String()
			qc.Signatures[id], err = n.Signer.SignBytes(pv)
			require.NoError(t, err)
			if committing {
				qc.SealSignatures[id], err = n.Signer.SignBytes(sealBytes)
				require.NoError(t, err)
			}
		}
		return qc
	}
	voteHash, err := vote.Hash(crypto.SHA256)
	require.NoError(t, err)
	seal.PreviousHash = voteHash
	message, err := seal.SigBytes()
	require.NoError(t, err)
	for _, n := range f.OldNodes {
		qc.Signatures[n.PeerConf.ID.String()], err = n.Signer.SignBytes(message)
		require.NoError(t, err)
	}
	return qc
}

// New builds the fixture.
func New(t *testing.T, o Options) *Fixture {
	t.Helper()
	if o.Weights == nil {
		o.Weights = []uint64{6, 1, 1, 1}
	}
	if o.CommitSealRound == 0 {
		o.CommitSealRound = 4
		if o.After != nil {
			o.CommitSealRound = o.After.CommitSealRound + 8
		}
	}
	if o.SameCommitteeGenesis {
		require.Nil(t, o.After)
		require.Nil(t, o.Chain)
		o.NoJoiner = true
	}
	if o.SignedBy == 0 {
		o.SignedBy = 3
		switch {
		case o.SameCommitteeGenesis:
			o.SignedBy = 2*len(o.Weights)/3 + 1
		case o.After != nil:
			o.SignedBy = 2
		}
	}
	if o.Frozen == nil {
		o.Frozen = bytes.Repeat([]byte{5}, 32)
	}
	require.GreaterOrEqual(t, len(o.Weights), 4)
	f := &Fixture{FrozenParent: bytes.Clone(o.Frozen), CommitSealRound: o.CommitSealRound, seed: o.DeterministicSeed}
	f.Governed = o.Governed || (o.After != nil && o.After.Governed)
	if f.Governed {
		require.True(t, o.After == nil || (o.After.Governed && o.Installed != nil && !o.Recovery), "a governed fixture follows an installed governed one")
		require.Nil(t, o.Chain, "the governed fixture builds its signed genesis")
	}
	f.Checkpoint = f.Governed || o.Checkpoint || (o.After != nil && o.After.Checkpoint) || (o.Chain != nil && o.Chain.Checkpoint)
	f.Derived = f.Checkpoint || o.Derived || (o.After != nil && o.After.Derived) || (o.Chain != nil && o.Chain.Derived)
	f.UTBFinal = f.Derived || o.UTBFinal || (o.After != nil && o.After.UTBFinal) || (o.Chain != nil && o.Chain.UTBFinal)
	f.UTB = f.UTBFinal || o.UTB || (o.After != nil && o.After.UTB) || (o.Chain != nil && o.Chain.UTB)
	o.UTB = f.UTB
	switch {
	case o.After != nil:
		f.Old, f.OldNodes = o.After.Old, o.After.NewNodes
	case o.Chain != nil:
		f.OldNodes, f.Old = o.Chain.OldNodes, o.Chain.Old
	default:
		genesisSize := 4
		if o.SameCommitteeGenesis {
			genesisSize = len(o.Weights)
		}
		f.OldNodes = make([]*testutils.TestNode, genesisSize)
		for i := range f.OldNodes {
			f.OldNodes[i] = f.newNode(t)
		}
		if f.Governed {
			var roots []*types.NodeInfo
			for _, n := range f.OldNodes {
				info := n.NodeInfo(t)
				info.Stake = governedGenesisWeight
				roots = append(roots, info)
			}
			var err error
			f.Old, err = quorumweight.NewTrustBase(Network, roots, types.WithEpochStart(1))
			require.NoError(t, err)
			for _, n := range f.OldNodes {
				require.NoError(t, f.Old.Sign(n.PeerConf.ID.String(), n.Signer))
			}
		} else {
			f.Old = testtrustbase.NewTrustBaseFromSigners(t, Signers(f.OldNodes)).(*types.RootTrustBaseV1)
		}
	}
	genesisID, err := f.Old.Hash(crypto.SHA256)
	require.NoError(t, err)
	copy(f.Genesis[:], genesisID)
	// the epoch whose committee commits this handoff: the genesis (epoch 1, scheme 1, unit) or the first activation's (epoch 2,
	// scheme 2, weighted)
	oldID, oldEpoch, oldVersion, oldTB, oldCfg := genesisID, uint64(1), uint64(1), f.Old, votesig.Config{}
	_ = oldCfg
	bodyEpoch, aMin, activate, ordered := uint64(2), uint64(7), uint64(7), uint64(4)
	hOld := f.NewHistory(t) // the verified history up to the committee that commits this handoff
	if f.Governed {
		oldCfg, err = hOld.Signing(1)
		require.NoError(t, err)
	}
	if o.After != nil {
		h := o.After.History
		if h == nil || !o.LastLinkOnly {
			h, err = hOld.VerifyEnvelope(o.After.Envelope)
			require.NoError(t, err, "the preceding activations must be valid")
		}
		hOld = h
		tip := h.Tip()
		oldCfg, err = h.Signing(tip.Epoch())
		require.NoError(t, err)
		tipID := tip.BodyID()
		oldID, oldEpoch, oldVersion, oldTB = tipID[:], tip.Epoch(), tip.Version(), tip.Projection()
		bodyEpoch, aMin, activate, ordered = oldEpoch+1, tip.Start()+8, tip.Start()+8, o.CommitSealRound
		f.Prev = o.After
	}

	stay := 3 // a primary of four replaces one member; a larger committee keeps all four and adds, as a joiner does (continuity needs more than 2/3 unchanged)
	if len(o.Weights) > 4 {
		stay = 4
	}
	if o.NoJoiner {
		stay = min(len(f.OldNodes), len(o.Weights))
	}
	f.NewNodes = append([]*testutils.TestNode(nil), f.OldNodes[:stay]...)
	for len(f.NewNodes) < len(o.Weights) {
		f.NewNodes = append(f.NewNodes, f.newNode(t))
	}
	if o.Recovery {
		require.NotNil(t, o.After, "a recovery follows the primary it replaces")
		require.NotNil(t, o.Installed, "a recovery replaces the primary's installed configuration")
		f.NewNodes = append([]*testutils.TestNode(nil), o.After.OldNodes...) // K's root committee is the one the primary replaced
		o.Weights = make([]uint64, len(f.NewNodes))
		for i, n := range f.NewNodes {
			for _, id := range o.After.Incumbent {
				if id.RootNodeID == n.PeerConf.ID.String() {
					o.Weights[i] = id.Weight
				}
			}
			require.NotZero(t, o.Weights[i], "every K member is a node of the replaced committee")
		}
	}
	if o.WeightsByNodeID && !o.Recovery {
		ordered := slices.Clone(f.NewNodes)
		slices.SortFunc(ordered, func(a, b *testutils.TestNode) int {
			return strings.Compare(a.PeerConf.ID.String(), b.PeerConf.ID.String())
		})
		weights := make([]uint64, len(ordered))
		for i, node := range f.NewNodes {
			weights[i] = o.Weights[slices.Index(ordered, node)]
		}
		o.Weights = weights
	}
	for i, n := range f.NewNodes {
		verifier, err := n.Signer.Verifier()
		require.NoError(t, err)
		key, err := verifier.MarshalPublicKey()
		require.NoError(t, err)
		f.Members = append(f.Members, epochtrust.Member{StakingID: fmt.Sprintf("stake-%d", i), NodeID: n.PeerConf.ID.String(), ConsensusKey: key, Weight: o.Weights[i]})
	}
	var total uint64
	for _, w := range o.Weights {
		total += w
	}
	prior, err := q3format.Prior{Network: Network, Epoch: oldEpoch, BodyVersion: oldVersion, Identity: oldID}.Hash()
	require.NoError(t, err)
	cfg := f.Protocol()
	body := q3format.BodyV3{Network: Network, Epoch: bodyEpoch, EarliestActivation: aMin, Members: f.Members, RootThreshold: total*2/3 + 1,
		StateSummary: bytes.Repeat([]byte{0x22}, 32), PredecessorHash: prior, Config: cfg}
	operator, err := handoffstate.D4OperatorCandidateDigest(f.Members)
	require.NoError(t, err)
	var shardConf *types.PartitionDescriptionRecord
	genesisEVM, validators := f.newNodes(t, len(f.Old.RootNodes))
	// The fixture's primary replaces one of four members while the weights move from unit to the heavy member; the distance budget is
	// widened so that these tests exercise installation and replay, not the budget (continuity has its own tests).
	t2 := 2500 * time.Millisecond
	if o.EVMT2 > 0 {
		t2 = o.EVMT2
	}
	shardConf = &types.PartitionDescriptionRecord{Version: 1, NetworkID: Network, PartitionID: PartitionID, ShardID: types.ShardID{},
		PartitionTypeID: 8, TypeIDLen: 8, UnitIDLen: 256, T2Timeout: t2, Validators: validators, Epoch: 0, EpochStart: 1,
		PartitionParams: map[string]string{storage.ParamContinuityMaxDist: "2/1"}}
	maps.Copy(shardConf.PartitionParams, o.Params)
	if f.Governed && o.After == nil {
		require.True(t, o.Assignment, "governed fixture requires the committed assignment")
		shardConf.PartitionParams[assignment.QualityProfileParam] = "1"
		shardConf.PartitionParams[assignment.QualityGenesisBondUnitParam] = "1"
		shardConf.PartitionParams[epochtrust.CouplingParam] = "true"
		for _, v := range validators {
			v.Stake = governedGenesisWeight
		}
	}
	if !o.Assignment && o.After == nil && o.Installed == nil {
		require.NoError(t, storage.AssignIndependentEVMIDs(shardConf))
	}
	f.GenesisEVM = genesisEVM
	if o.After != nil {
		shardConf = o.After.ShardConf // the same shard: the node's orchestration holds one configuration of it
		f.GenesisEVM = o.After.GenesisEVM
	}
	if o.Installed != nil {
		shardConf = o.Installed
	}
	f.ShardConf = shardConf
	f.ExtraSigners = make(map[string]abcrypto.Signer)
	if f.ShardNodes == nil {
		f.ShardNodes = make(map[string]*testutils.TestNode)
	}
	for _, e := range o.ExtraShards {
		nodes, infos := f.newNodes(t, e.Validators)
		for _, n := range nodes {
			f.ExtraSigners[n.PeerConf.ID.String()] = n.Signer
			f.ShardNodes[n.PeerConf.ID.String()] = n
		}
		t2 := e.T2Timeout
		if t2 == 0 {
			t2 = shardConf.T2Timeout
		}
		typeID := e.TypeID
		if typeID == 0 {
			typeID = 8
		}
		conf := &types.PartitionDescriptionRecord{Version: 1, NetworkID: Network, PartitionID: e.Partition, ShardID: e.Shard,
			PartitionTypeID: typeID, TypeIDLen: 8, UnitIDLen: 256, T2Timeout: t2, Validators: infos, Epoch: 0, EpochStart: 1}
		conf.PartitionParams = maps.Clone(e.Params)
		require.NoError(t, storage.AssignIndependentEVMIDs(conf))
		f.ExtraConfs = append(f.ExtraConfs, conf)
	}
	if o.Assignment {
		operator = f.assignment(t, o, oldID)
	}
	body.ChangeRecordHash = handoffstate.D4CandidateContextHash(Network, oldID, attempt, operator[:], body.EarliestActivation)
	require.NoError(t, body.Validate())
	f.Body = body
	bodyID := body.Identity()

	orderIDs := f.Incumbent
	if o.Installed != nil && o.After != nil {
		orderIDs = o.After.Identities
	}
	if o.InstalledIdentities != nil {
		orderIDs = o.InstalledIdentities
	}
	for prior := o.After; len(orderIDs) == 0 && prior != nil; prior = prior.Prev {
		orderIDs = prior.Incumbent
	}
	if len(orderIDs) == 0 {
		orderIDs, err = storage.IndependentEVMIdentities(f.ShardConf)
		require.NoError(t, err)
	}
	var state *storage.ShardInfo
	if o.ShardState != nil {
		copyState := *o.ShardState
		copyIR := *o.ShardState.IR
		copyState.IR = &copyIR
		state = &copyState
	} else {
		state, err = storage.NewShardInfo(f.ShardConf, crypto.SHA256, orderIDs)
		require.NoError(t, err)
	}
	state.IR.BlockHash = bytes.Clone(o.Frozen)
	state.IR.Hash = bytes.Repeat([]byte{0x37}, 32)
	if (f.Checkpoint || o.CertifiedBlock) && state.IR.RoundNumber == 0 { // a certified EVM block of a positive shard round, which a descriptor names
		state.IR.RoundNumber, state.TR.Round = state.TR.Round, state.TR.Round+1
		if state.AssignmentStart != 0 {
			state.TR.Leader = identityfix.OrderLeader(f.ShardConf, orderIDs, state.AssignmentStart, state.TR.Round)
		}
		if state.IR.SummaryValue == nil {
			state.IR.SummaryValue = []byte{}
		}
		if state.IR.Timestamp == 0 {
			state.IR.Timestamp = types.NewTimestamp() - o.Age
		}
	}
	var qualityLeader *rctypes.LeaderState
	if f.Governed {
		qualityLeader = f.governedClosingState(t, state, hOld)
	}
	state.RootHash = bytes.Clone(state.IR.Hash) // the last certified root hash is the state hash of the input record
	if body.Config.Derived() {
		// revision 4 fixes a Commit's activation round (storage.CommitActivationRound): the committed control below comes from the executor's
		// own Commit transition, which refuses any other
		want, ok := storage.CommitActivationRound(activate, ordered)
		require.True(t, ok)
		activate = want
	}
	trHash, err := state.TR.Hash()
	require.NoError(t, err)
	if o.Assignment { // a coupled handoff commits the technical record derived from the candidate's successor assignment
		derived, derr := storage.AssignmentSuccessorTRHash(state, f.Candidate, activate, crypto.SHA256)
		switch {
		case derr == nil:
			trHash = derived
		case o.MutateCandidate == nil && o.EVMWeights == nil && o.CandidateRootWeights == nil:
			require.NoError(t, derr) // only a deliberately malformed candidate may fail to derive
		}
	}

	f.Evidence = q3format.Evidence{Summary: bytes.Clone(body.StateSummary), FrozenParent: bytes.Clone(o.Frozen), CandidateDigest: operator[:]}
	record := handoffstate.OrderedHandoffRecord{Network: Network, Epoch: oldEpoch, Attempt: attempt, OrderedRound: ordered, ActivationRound: activate,
		PredecessorBodyID: oldID, NextBodyID: bodyID[:], SuccessorTRHash: trHash, Kind: "commit",
		FrozenID: handoffstate.D4FrozenID(bodyID[:], f.Evidence.Summary, f.Evidence.FrozenParent, f.Evidence.CandidateDigest, attempt, oldID)}
	ctx := q3format.ContextFor(body, attempt, [32]byte(f.Evidence.CandidateDigest))
	for i, m := range f.Members {
		if o.Recovery && !o.WithRecoveryReceipts {
			break // an exact recovery K needs no readiness receipts and carries none
		}
		r, err := q3format.SignReceipt(ctx, m.NodeID, f.NewNodes[i].Signer)
		require.NoError(t, err)
		f.Receipts = append(f.Receipts, r)
	}
	sort.Slice(f.Receipts, func(a, b int) bool { return f.Receipts[a].NodeID < f.Receipts[b].NodeID }) // the envelope orders them by node id
	control := handoffstate.ControlState{Network: Network, Epoch: oldEpoch, Attempt: attempt, OrderedRound: ordered, PredecessorBodyID: oldID, Phase: "committed",
		RecordBytes: record.Bytes(), PreviousDigest: bytes.Repeat([]byte{4}, 32), FrozenParent: bytes.Clone(o.Frozen), Pos: bytes.Clone(o.SourceState), VR: bytes.Clone(o.ControlVR)}
	if body.Config.Derived() {
		freeze := record
		freeze.Kind, freeze.OrderedRound, freeze.SuccessorTRHash = "freeze", ordered-1, make([]byte, sha256.Size)
		message, err := storage.EndorsementBytes(freeze)
		require.NoError(t, err)
		signatures := make(map[string]hex.Bytes, o.SignedBy)
		for _, n := range f.OldNodes[:o.SignedBy] {
			signatures[n.PeerConf.ID.String()], err = n.Signer.SignBytes(message)
			require.NoError(t, err)
		}
		var rawReceipts []byte
		if len(f.Receipts) != 0 {
			rawReceipts, err = q3format.EncodeReceipts(f.Receipts)
			require.NoError(t, err)
		}
		f.FreezeCompanion, err = (storage.FreezeV3Authorization{Version: 3, Body: body.Encode(), Parent: f.Evidence.FrozenParent,
			Candidate: f.Evidence.CandidateDigest, Preimage: f.Candidate, Receipts: rawReceipts, Signatures: signatures}).Bytes()
		require.NoError(t, err)
		// The committed control is the one the executor derives from the endorsed state when it executes the Commit, never one built by hand:
		// the endorsed state alone holds the candidate digest of a coupled Freeze (#1381), and the Commit carries only the Freeze companion hash.
		companionHash := sha256.Sum256(f.FreezeCompanion)
		endorsed := handoffstate.ControlState{Network: Network, Epoch: oldEpoch, Attempt: attempt, OrderedRound: freeze.OrderedRound, PredecessorBodyID: oldID,
			Phase: "endorsed", RecordBytes: freeze.Bytes(), PreviousDigest: bytes.Repeat([]byte{4}, 32), FrozenParent: bytes.Clone(o.Frozen),
			FreezeCompanionHash: companionHash[:], Pos: bytes.Clone(o.SourceState), VR: bytes.Clone(o.ControlVR)}
		if len(f.Candidate) != 0 {
			endorsed.CandidateDigest = bytes.Clone(f.Evidence.CandidateDigest)
		}
		committed, err := storage.CommittedHandoffControl(&endorsed, record.Bytes(), true)
		require.NoError(t, err, "the fixture's Commit must be one the executor executes")
		committed.Pos, committed.VR = bytes.Clone(o.SourceState), bytes.Clone(o.ControlVR) // what the executor writes into every block's control
		control = *committed
	}
	if len(f.Candidate) == 0 {
		control.UnackedParent = bytes.Clone(control.FrozenParent) // the executor's root-only H: pending until the EVM certifies after this parent
	}
	key := types.PartitionShardID{PartitionID: PartitionID, ShardID: types.ShardID{}.Key()}
	states := storage.ShardStates{States: map[types.PartitionShardID]*storage.ShardInfo{key: state}, Changed: storage.ShardSet{key: {}}, Control: &control, Leader: qualityLeader}
	for i, conf := range f.ExtraConfs {
		extra, err := storage.NewShardInfo(conf, crypto.SHA256)
		require.NoError(t, err)
		if o.ExtraShards[i].Presents {
			extra.IR.BlockHash, extra.IR.Hash = bytes.Clone(o.Frozen), bytes.Repeat([]byte{0x38}, 32)
			extra.IR.RoundNumber, extra.TR.Round = extra.TR.Round, extra.TR.Round+1
			if extra.AssignmentStart != 0 && len(conf.Validators) > 1 {
				ids, err := storage.IndependentEVMIdentities(conf)
				require.NoError(t, err)
				extra.TR.Leader = identityfix.OrderLeader(conf, ids, extra.AssignmentStart, extra.TR.Round)
			}
			if extra.IR.SummaryValue == nil {
				extra.IR.SummaryValue = []byte{}
			}
			extra.IR.Timestamp = types.NewTimestamp() - o.Age
			extra.RootHash = bytes.Clone(extra.IR.Hash)
		}
		extraKey := types.PartitionShardID{PartitionID: conf.PartitionID, ShardID: conf.ShardID.Key()}
		states.States[extraKey] = extra
		states.Changed[extraKey] = struct{}{}
	}
	stamp := types.NewTimestamp() - o.Age
	referenceTime := state.IR.Timestamp // of the earlier certificate the frozen record was built on
	switch {
	case referenceTime != 0:
	case o.DeterministicSeed != 0:
		referenceTime = 1 // the state root binds it, so it may not come from the clock
	default:
		referenceTime = stamp
	}
	for _, si := range states.States { // changed in the checkpoint's own block
		si.Reference = rctypes.ShardReference{Round: o.CommitSealRound - 1, Time: referenceTime, Epoch: oldEpoch, Own: true}
	}
	tree, _, err := states.UnicityTree(crypto.SHA256)
	require.NoError(t, err)
	path, err := tree.Certificate(handoffstate.D4ControlPartition)
	require.NoError(t, err)
	f.OldEpoch, f.OldSigning = oldEpoch, oldCfg
	qc := f.certify(t, oldCfg, oldEpoch, o.CommitSealRound+1, o.SignedBy, stamp, tree.RootHash())
	f.Proof = handoff.OldCommitProof{Profile: handoffstate.D4Profile, Record: record, Control: control, ControlPath: path, CommitQC: qc}
	if f.UTB { // the old committee endorses the successor entry the committed handoff implies, with the same signers as the certificate
		chain, err := hOld.UTBUnsigned()
		require.NoError(t, err)
		profile, at := checkpoint.IntentSummary, (*checkpoint.State)(nil)
		if f.Checkpoint {
			profile, at = checkpoint.Checkpoint, &checkpoint.State{Record: record, FrozenParent: control.FrozenParent, Root: tree.RootHash(), Partition: PartitionID,
				Shard: types.ShardID{}, ConfHash: state.ShardConfHash, IR: state.IR}
			if o.CommitLeaf > 0 {
				conf := f.ExtraConfs[o.CommitLeaf-1]
				si := states.States[types.PartitionShardID{PartitionID: conf.PartitionID, ShardID: conf.ShardID.Key()}]
				at.Partition, at.Shard, at.ConfHash, at.IR = conf.PartitionID, conf.ShardID, si.ShardConfHash, si.IR
			}
		}
		entry, err := checkpoint.Successor(profile, chain[len(chain)-1], utb.FromWeightSet(Network, bodyEpoch, activate, f.Members, body.RootThreshold, body.StateSummary, body.ChangeRecordHash), at)
		require.NoError(t, err)
		if f.Checkpoint && o.Commitment != nil {
			entry.StateHash = bytes.Clone(o.Commitment)
		}
		unsigned, err := entry.SigBytes()
		require.NoError(t, err)
		endorsed := qc
		qc.Envelope = votesig.EnvelopeUTB
		if f.UTBFinal { // not in the certificate that commits the handoff but in one of the empty block after it
			endorsed = f.certify(t, oldCfg, oldEpoch, o.CommitSealRound+2, o.SignedBy, stamp, tree.RootHash())
			qc.Envelope, endorsed.Envelope = votesig.EnvelopeUTBFinal, votesig.EnvelopeUTBFinal
			f.Proof.Endorsement = endorsed
		}
		endorsed.UTB = &rctypes.UTBCertificate{Unsigned: unsigned, Signatures: map[string]hex.Bytes{}}
		for _, n := range f.OldNodes[:o.SignedBy] {
			endorsed.UTB.Signatures[n.PeerConf.ID.String()], err = n.Signer.SignBytes(unsigned)
			require.NoError(t, err)
		}
	}
	f.ProofBytes, err = types.Cbor.Marshal(f.Proof)
	require.NoError(t, err)
	// the old committee's certificates of the checkpoint: what the shard's last certified record becomes
	oldBlock := &storage.ExecutedBlock{HashAlgo: crypto.SHA256, RootHash: tree.RootHash(), ShardState: states}
	certificates, err := oldBlock.GenerateCertificates(qc, states.Changed, slog.New(slog.NewTextHandler(io.Discard, nil)))
	require.NoError(t, err)
	require.Len(t, certificates, 1+len(o.ExtraShards))
	shardInfo := abdrc.ShardInfo{Partition: PartitionID, Shard: types.ShardID{}, T2Timeout: state.T2Timeout, RootHash: state.RootHash,
		PrevEpochStat: state.PrevEpochStat, Stat: state.Stat, PrevEpochFees: state.PrevEpochFees, Fees: state.Fees, IR: state.IR, IRTR: state.TR,
		ShardConfHash: state.ShardConfHash, Reference: &state.Reference, AssignmentStart: state.AssignmentStart, UC: &state.LastCR.UC, TR: &state.LastCR.Technical, LastQualityPair: state.LastCR.QualityPair}
	f.Snapshot = &abdrc.CommittedBlock{Block: &rctypes.BlockData{Version: rctypes.VersionHandoff, Epoch: oldEpoch, Round: o.CommitSealRound, Timestamp: stamp, Payload: &rctypes.Payload{Version: rctypes.VersionHandoff}},
		ShardInfo: []abdrc.ShardInfo{shardInfo}, Control: &control, Leader: qualityLeader, CommitQc: qc}
	for _, conf := range f.ExtraConfs {
		si := states.States[types.PartitionShardID{PartitionID: conf.PartitionID, ShardID: conf.ShardID.Key()}]
		f.Snapshot.ShardInfo = append(f.Snapshot.ShardInfo, abdrc.ShardInfo{Partition: conf.PartitionID, Shard: conf.ShardID, T2Timeout: si.T2Timeout, RootHash: si.RootHash,
			PrevEpochStat: si.PrevEpochStat, Stat: si.Stat, PrevEpochFees: si.PrevEpochFees, Fees: si.Fees, IR: si.IR, IRTR: si.TR,
			ShardConfHash: si.ShardConfHash, Reference: &si.Reference, AssignmentStart: si.AssignmentStart, UC: &si.LastCR.UC, TR: &si.LastCR.Technical})
	}

	f.Link = q3format.Link{Body: body, Evidence: f.Evidence, Preimage: bytes.Clone(f.Candidate), Proof: f.ProofBytes, Receipts: f.Receipts}
	if o.Registry != nil && !f.Derived { // a successor of revision 4 always comes with its candidate
		f.Link.Preimage = nil // a primary's link needs no preimage; the history's readiness check decodes the evmassign candidate only
	}
	threshold := oldTB.QuorumThreshold
	var signed uint64
	for _, n := range f.OldNodes[:o.SignedBy] {
		for _, m := range oldTB.RootNodes {
			if m.NodeID == n.PeerConf.ID.String() {
				signed += m.Stake
			}
		}
	}
	mutated := o.MutateCandidate != nil || o.CandidateRootWeights != nil || o.EVMWeights != nil
	if signed < threshold || ((o.Recovery || f.Derived) && mutated) { // a negative fixture: the layer under test, not this builder, refuses it
		// a commit below the old threshold authenticates nothing: the claim is what an honest history would derive for the record
		f.Claim = q3format.Claim{Epoch: bodyEpoch, Start: activate, BodyID: bodyID, PriorVersion: oldVersion}
		copy(f.Claim.CommitID[:], record.ID())
		copy(f.Claim.PriorID[:], oldID)
	} else {
		next, err := hOld.WithV3(f.Link)
		require.NoError(t, err, "the fixture must be a valid activation")
		f.Claim = next.Tip().Claim()
		f.History = next
	}
	f.Link.Claim = f.Claim
	f.Envelope = q3format.Envelope{RootInput: []byte{0xAB}, TargetParent: bytes.Clone(o.Frozen), Links: []q3format.Link{f.Link}}
	if o.After != nil && !o.LastLinkOnly { // retain the whole lineage so the history rebuilds from the genesis alone
		f.Envelope.Links = append(append([]q3format.Link(nil), o.After.Envelope.Links...), f.Link)
	}
	f.EnvelopeBytes, err = f.Envelope.Encode()
	require.NoError(t, err)
	return f
}

// assignment builds the coupled candidate for the successor committee and returns its digest, which the body binds.
func (f *Fixture) assignment(t *testing.T, o Options, oldID []byte) [32]byte {
	t.Helper()
	if o.Recovery {
		return f.recoveryAssignment(t, o, oldID)
	}
	root := make([]epochtrust.RootMember, len(f.Members))
	for i, m := range f.Members {
		root[i] = epochtrust.RootMember{NodeID: m.NodeID, Key: m.ConsensusKey, Weight: m.Weight}
	}
	sort.Slice(root, func(i, j int) bool { return root[i].NodeID < root[j].NodeID })
	if o.CandidateRootWeights != nil {
		for i := range root {
			root[i].Weight = o.CandidateRootWeights[i]
		}
	}
	type evmKey struct {
		signer abcrypto.Signer
		info   *types.NodeInfo
	}
	f.EVMSigners = make(map[string]abcrypto.Signer)
	keys := make([]evmKey, len(root))
	validators := make([]*types.NodeInfo, len(root))
	for i, m := range root {
		weight := m.Weight
		if o.EVMWeights != nil {
			weight = o.EVMWeights[i]
		}
		if o.After == nil {
			// a root member that stays keeps its EVM validator, so the primary differs from K by one replaced member only
			retained := min(max(3, len(f.Members)-1), len(f.OldNodes))
			if o.SameCommitteeGenesis {
				retained = len(f.OldNodes)
			}
			if j := slices.IndexFunc(f.OldNodes[:retained], func(n *testutils.TestNode) bool { return n.PeerConf.ID.String() == m.NodeID }); j >= 0 {
				v := f.ShardConf.Validators[j]
				kept := &types.NodeInfo{NodeID: v.NodeID, SigKey: bytes.Clone(v.SigKey), Stake: weight}
				keys[i] = evmKey{f.GenesisEVM[j].Signer, kept}
				validators[i] = keys[i].info
				f.EVMSigners[kept.NodeID] = keys[i].signer
				if f.ShardNodes == nil {
					f.ShardNodes = make(map[string]*testutils.TestNode)
				}
				f.ShardNodes[kept.NodeID] = f.GenesisEVM[j]
				continue
			}
		}
		if o.After != nil && f.Governed {
			if j := slices.IndexFunc(o.After.Identities, func(id assignment.Identity) bool { return id.RootNodeID == m.NodeID }); j >= 0 {
				id := o.After.Identities[j]
				keys[i] = evmKey{o.After.EVMSigners[id.EVMNodeID], &types.NodeInfo{NodeID: id.EVMNodeID, SigKey: bytes.Clone(id.EVMKey), Stake: weight}}
				validators[i] = keys[i].info
				f.EVMSigners[id.EVMNodeID] = keys[i].signer
				continue
			}
		}
		if o.PeerEVM {
			node := f.newNode(t)
			info := node.NodeInfo(t)
			info.Stake = weight
			keys[i] = evmKey{node.Signer, info}
			validators[i] = info
			f.EVMSigners[info.NodeID] = node.Signer
			if f.ShardNodes == nil {
				f.ShardNodes = make(map[string]*testutils.TestNode)
			}
			f.ShardNodes[info.NodeID] = node
			continue
		}
		signer := f.newSigner(t)
		verifier, err := signer.Verifier()
		require.NoError(t, err)
		pub, err := verifier.MarshalPublicKey()
		require.NoError(t, err)
		keys[i] = evmKey{signer, &types.NodeInfo{NodeID: nodeid.Named(fmt.Sprintf("evm-%d", i)), SigKey: pub, Stake: weight}}
		validators[i] = keys[i].info
		f.EVMSigners[keys[i].info.NodeID] = signer
	}
	succ, err := epochtrust.NewSuccessor(f.ShardConf, validators)
	require.NoError(t, err)
	f.Successor = succ
	ctx := assignment.PoPContext{Network: Network, Attempt: attempt}
	copy(ctx.Predecessor[:], oldID)
	var bindings []epochtrust.Binding
	for i, k := range keys {
		bindings = append(bindings, epochtrust.Binding{RootNodeID: root[i].NodeID, EVMNodeID: k.info.NodeID})
	}
	f.Identities = identityfix.Identities(root, succ, bindings)
	var err2 error
	ctx.Identities, err2 = assignment.IdentitiesDigest(f.Identities)
	require.NoError(t, err2)
	// K is a fabricated incumbent committee bound to the installed validators; tests that run lifecycle checks record it as the
	// shard's genesis baseline (Incumbent, BaseAssignment).
	if f.Governed && o.After != nil {
		f.Incumbent = slices.Clone(o.After.Identities)
		f.governedIdentities(t, o.After.Body.Epoch)
		ctx.Identities, err2 = assignment.IdentitiesDigest(f.Identities)
		require.NoError(t, err2)
		incDigest, err2 := assignment.IdentitiesDigest(f.Incumbent)
		require.NoError(t, err2)
		f.BaseAssignment, err2 = assignment.AssignmentHash(f.ShardConf, incDigest)
		require.NoError(t, err2)
	} else if o.After != nil { // K is the last acknowledged committee: the pending primary does not change it
		f.Incumbent, f.BaseAssignment = o.After.Incumbent, o.After.BaseAssignment
	} else {
		var incRoot []epochtrust.RootMember
		var incBindings []epochtrust.Binding
		for i, v := range f.ShardConf.Validators {
			verifier, err := f.OldNodes[i].Signer.Verifier()
			require.NoError(t, err)
			key, err := verifier.MarshalPublicKey()
			require.NoError(t, err)
			id := f.OldNodes[i].PeerConf.ID.String()
			incRoot = append(incRoot, epochtrust.RootMember{NodeID: id, Key: key, Weight: v.Stake})
			incBindings = append(incBindings, epochtrust.Binding{RootNodeID: id, EVMNodeID: v.NodeID})
		}
		f.Incumbent = identityfix.Identities(incRoot, f.ShardConf, incBindings)
		if f.Governed {
			f.governedIdentities(t, 0)
			f.governedGenesis(t)
			succ, err = epochtrust.NewSuccessor(f.ShardConf, validators)
			require.NoError(t, err)
			f.Successor = succ
			ctx.Identities, err2 = assignment.IdentitiesDigest(f.Identities)
			require.NoError(t, err2)
		}
		incDigest, err2 := assignment.IdentitiesDigest(f.Incumbent)
		require.NoError(t, err2)
		f.BaseAssignment, err2 = assignment.AssignmentHash(f.ShardConf, incDigest)
		require.NoError(t, err2)
	}
	f.Authorization = identityfix.Authorization(Network, oldID, f.BaseAssignment, f.Incumbent)
	var pops []assignment.PoP
	for _, k := range keys {
		if f.Governed {
			break // governed candidates reference standing offers
		}
		pop, err := assignment.SignPoP(k.signer, ctx, succ, k.info.NodeID)
		require.NoError(t, err)
		pops = append(pops, pop)
	}
	sort.Slice(pops, func(i, j int) bool { return pops[i].NodeID < pops[j].NodeID }) // proofs follow the validators' NodeID order
	raw, err := types.Cbor.Marshal(succ)
	require.NoError(t, err)
	old, err := epochtrust.PDRHash(f.ShardConf)
	require.NoError(t, err)
	c := assignment.Candidate{Version: assignment.CandidateVersion, Kind: assignment.KindPrimary, Network: Network, Predecessor: bytes.Clone(oldID), Attempt: attempt, RootMembers: root,
		OldShardEpoch: f.ShardConf.Epoch, OldActiveHash: old[:], Assignment: raw, PoPs: pops, Bindings: bindings, Identities: f.Identities, Authorization: f.Authorization}
	if o.MutateCandidate != nil {
		o.MutateCandidate(&c)
	}
	if (o.Checkpoint || f.Governed) && o.Registry == nil && !o.V6 {
		// The checkpoint profile uses committed standing-offer references in place of per-result possession proofs.
		c.PoPs = nil
		refs := make([]assignment.StandingReference, len(c.Identities))
		for i, m := range c.Identities {
			refs[i] = assignment.StandingReference{Version: 1, Digest: sha256.Sum256(m.StakingID)}
		}
		if f.Governed {
			f.governedResult(t, &c, o.Departed)
		}
		f.Candidate, err = (assignment.StandingCandidate{Candidate: c, SourceRef: f.Authorization.ResultID, References: refs}).Encode()
		require.NoError(t, err)
		return sha256.Sum256(f.Candidate)
	}
	if o.Registry != nil {
		result := sha256.Sum256([]byte("q3fixture VR result"))
		v6 := rootregistry.CandidateV6{Version: rootregistry.CandidateV6Version, Kind: c.Kind, Network: c.Network, Predecessor: c.Predecessor, Attempt: c.Attempt,
			RootMembers: c.RootMembers, OldShardEpoch: c.OldShardEpoch, OldActiveHash: c.OldActiveHash, Assignment: c.Assignment, PoPs: c.PoPs,
			Supersedes: c.Supersedes, Bindings: c.Bindings, Identities: c.Identities, Authorization: c.Authorization, ReplacedAssignment: c.ReplacedAssignment,
			SourceRef: result[:], RegistryChanges: o.Registry(f.ExtraConfs)}
		f.Candidate, err = v6.Encode()
		require.NoError(t, err)
		return sha256.Sum256(f.Candidate)
	}
	if o.V6 {
		ref := bytes.Repeat([]byte{0x6e}, 32)
		if c.Authorization != nil && len(c.Authorization.ResultID) == 32 {
			ref = bytes.Clone(c.Authorization.ResultID)
		}
		f.Candidate, err = rootregistry.CandidateV6{Version: rootregistry.CandidateV6Version, Kind: c.Kind, Network: c.Network, Predecessor: c.Predecessor,
			Attempt: c.Attempt, RootMembers: c.RootMembers, OldShardEpoch: c.OldShardEpoch, OldActiveHash: c.OldActiveHash, Assignment: c.Assignment,
			PoPs: c.PoPs, Supersedes: c.Supersedes, Bindings: c.Bindings, Identities: c.Identities, Authorization: c.Authorization,
			ReplacedAssignment: c.ReplacedAssignment, SourceRef: ref}.Encode()
		require.NoError(t, err)
		return sha256.Sum256(f.Candidate)
	}
	f.Candidate, err = c.Encode()
	require.NoError(t, err)
	return sha256.Sum256(f.Candidate)
}

// recoveryAssignment builds the recovery of the unacknowledged primary o.After: evmassign.DeriveRecovery over that primary, so the
// candidate is exactly K with no fresh proofs, naming the assignment it replaces.
func (f *Fixture) recoveryAssignment(t *testing.T, o Options, oldID []byte) [32]byte {
	t.Helper()
	first, err := assignment.DecodeCommittedCandidate(o.After.Candidate)
	require.NoError(t, err)
	lc, succ, root, bindings, err := assignment.DeriveRecovery(assignment.Head{Candidate: first, Successor: o.After.Successor}, o.Installed)
	require.NoError(t, err)
	f.Successor, f.Incumbent, f.BaseAssignment, f.Authorization, f.Identities = succ, o.After.Incumbent, o.After.BaseAssignment, lc.Authorization, lc.Identities
	f.EVMSigners = make(map[string]abcrypto.Signer)
	for i, n := range f.GenesisEVM {
		f.EVMSigners[f.Prev.ShardConf.Validators[i].NodeID] = n.Signer
	}
	raw, err := types.Cbor.Marshal(succ)
	require.NoError(t, err)
	old, err := epochtrust.PDRHash(f.ShardConf)
	require.NoError(t, err)
	c := assignment.Candidate{Version: assignment.CandidateVersion, Kind: assignment.KindRecovery, Network: Network, Predecessor: bytes.Clone(oldID), Attempt: attempt,
		RootMembers: root, OldShardEpoch: f.ShardConf.Epoch, OldActiveHash: old[:], Assignment: raw, Bindings: bindings, Identities: lc.Identities,
		Authorization: lc.Authorization, ReplacedAssignment: lc.ReplacedAssignment}
	if f.Derived {
		prior := o.After.History.Tip()
		record := prior.ActivationCommitID()
		chain := assignment.Chain{BaseRootEpoch: prior.Epoch() - 1, BaseShardEpoch: first.OldShardEpoch, BaseActiveHash: first.OldActiveHash,
			Steps: []assignment.ChainStep{{RecordID: record[:]}}}
		c.Supersedes, err = chain.Supersession()
		require.NoError(t, err)
		_, installed, err := assignment.ActivatedFromPreimage(o.After.Candidate, prior.Start())
		require.NoError(t, err)
		hash, err := epochtrust.PDRHash(installed)
		require.NoError(t, err)
		c.OldShardEpoch, c.OldActiveHash = installed.Epoch, hash[:]
	}
	if o.MutateCandidate != nil {
		o.MutateCandidate(&c)
	}
	f.Candidate, err = c.Encode()
	require.NoError(t, err)
	return sha256.Sum256(f.Candidate)
}

// SealedLater is the same handoff as held by a root whose certificate of it is from a later block of the old epoch's empty suffix, rounds
// after this fixture's: the checkpoint block is that later block (the same state, and in revision 4 the same time), and the old committee
// certified it, with the endorsement in the block after, as it did the first. It is for the first activation of a chain only.
func (f *Fixture) SealedLater(t *testing.T, rounds uint64) *Fixture {
	t.Helper()
	require.Nil(t, f.Prev, "the first activation of a chain only")
	require.NotNil(t, f.History, "a valid activation only")
	require.NotZero(t, rounds)
	g := *f
	g.CommitSealRound = f.CommitSealRound + rounds
	first := f.Proof.CommitQC
	stamp, root, signedBy := f.Snapshot.Block.Timestamp, first.LedgerCommitInfo.Hash, len(first.Signatures)
	qc := f.certify(t, votesig.Config{}, 1, g.CommitSealRound+1, signedBy, stamp, root)
	qc.Envelope = first.Envelope
	g.Proof.CommitQC = qc
	if f.Proof.Endorsement != nil {
		endorsed := f.certify(t, votesig.Config{}, 1, g.CommitSealRound+2, signedBy, stamp, root)
		endorsed.Envelope = f.Proof.Endorsement.Envelope
		utbCert := *f.Proof.Endorsement.UTB
		endorsed.UTB = &utbCert
		g.Proof.Endorsement = endorsed
	} else if first.UTB != nil {
		utbCert := *first.UTB
		qc.UTB = &utbCert
	}
	var err error
	g.ProofBytes, err = types.Cbor.Marshal(g.Proof)
	require.NoError(t, err)
	snapshot, block := *f.Snapshot, *f.Snapshot.Block
	block.Round = g.CommitSealRound
	snapshot.Block, snapshot.CommitQc = &block, qc
	g.Snapshot = &snapshot
	g.Link = f.Link
	g.Link.Proof = g.ProofBytes
	next, err := f.NewHistory(t).WithV3(g.Link)
	require.NoError(t, err, "the later certificate must authenticate the same activation")
	g.History, g.Claim = next, next.Tip().Claim()
	g.Link.Claim = g.Claim
	g.Envelope = q3format.Envelope{RootInput: bytes.Clone(f.Envelope.RootInput), TargetParent: bytes.Clone(f.Envelope.TargetParent), Links: []q3format.Link{g.Link}}
	g.EnvelopeBytes, err = g.Envelope.Encode()
	require.NoError(t, err)
	return &g
}
