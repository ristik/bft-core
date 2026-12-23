package checkpoint_test

import (
	"bytes"
	"crypto"
	"github.com/unicitynetwork/bft-core/internal/testutils/identityfix"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/encoding/word"
	q3format "github.com/unicitynetwork/bft-core/core/epoch/format"
	"github.com/unicitynetwork/bft-core/core/epoch/trust"
	"github.com/unicitynetwork/bft-core/core/handoff"
	handoffstate "github.com/unicitynetwork/bft-core/core/handoff/state"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/votesig"
	"github.com/unicitynetwork/bft-core/core/trustbase"
	"github.com/unicitynetwork/bft-core/core/trustbase/checkpoint"
	"github.com/unicitynetwork/bft-core/internal/testutils/utbchain"
	"github.com/unicitynetwork/bft-go-base/types"
	"github.com/unicitynetwork/bft-go-base/types/hex"
)

const (
	network      = 5
	evmPartition = types.PartitionID(8)
	orderedRound = 1000
	activation   = 1020
	blockNumber  = 70000
	blockTime    = 1796385700
	certifiedAt  = 1796385600
)

func rep(b byte) []byte { return bytes.Repeat([]byte{b}, 32) }

func rep32(b byte) (out [32]byte) {
	copy(out[:], rep(b))
	return out
}

// fixture is one committed handoff of a chain with the checkpoint profile. Everything in it is fixed, and its tree is the one the root executor builds.
type fixture struct {
	members  []utbchain.Member
	trusted  *types.RootTrustBaseV1 // the genesis trust base
	genesis  *types.RootTrustBaseV2 // the entry it gives, the same under both profiles
	previous *types.RootTrustBaseV2 // of the outgoing epoch: the genesis, or the entry of epoch 2
	signing  votesig.Config         // of the outgoing epoch
	epoch    uint64                 // the outgoing epoch
	ordered  uint64                 // H's round
	active   uint64                 // H's activation round
	entry    *types.RootTrustBaseV2 // signed by the first three members
	record   handoffstate.OrderedHandoffRecord
	control  handoffstate.ControlState
	states   storage.ShardStates
	root     []byte
	pins     checkpoint.Pins
	body     []byte
	bodyHash [32]byte
	// bodyPredecessor replaces the predecessor hash the body derives, so a fixture can present the other version's form.
	bodyPredecessor []byte
	// recordPredecessor is the record's PredecessorBodyID: the pinned root genesis in the genesis epoch, another body id out of epoch 2.
	recordPredecessor []byte
	evidence          checkpoint.Evidence
	desc              checkpoint.Descriptor
	tweak             func(*rctypes.RoundInfo, *types.UnicitySeal) // changes the statement commitQC signs
}

func (f *fixture) trust() checkpoint.Trust {
	return checkpoint.Trust{Profile: checkpoint.Checkpoint, Previous: f.previous, Entry: f.entry, Signing: f.signing, Pins: f.pins}
}

func facts(members []utbchain.Member, epoch, start uint64, stateHash []byte) utb.SuccessorFacts {
	f := utbchain.Facts(members, epoch, start)
	f.StateHash = stateHash
	if epoch == 1 {
		f.ChangeRecordHash = nil
	}
	return f
}

func build(t *testing.T, prev *types.RootTrustBaseV2, f utb.SuccessorFacts) *types.RootTrustBaseV2 {
	t.Helper()
	e, err := utb.BuildUnsigned(prev, f)
	require.NoError(t, err)
	return e
}

func sign(t *testing.T, e *types.RootTrustBaseV2, members ...utbchain.Member) *types.RootTrustBaseV2 {
	t.Helper()
	for _, m := range members {
		require.NoError(t, e.Sign(m.ID, m.Signer))
	}
	return e
}

func entryID(t *testing.T, e *types.RootTrustBaseV2) [32]byte {
	t.Helper()
	id, err := e.EntryID()
	require.NoError(t, err)
	return id
}

func shardConf(members []utbchain.Member, partition types.PartitionID, shard types.ShardID, typeID types.PartitionTypeID) *types.PartitionDescriptionRecord {
	var validators []*types.NodeInfo
	for _, m := range members {
		validators = append(validators, &types.NodeInfo{NodeID: m.ID, SigKey: m.Key, Stake: 1})
	}
	return &types.PartitionDescriptionRecord{Version: 1, NetworkID: network, PartitionID: partition, ShardID: shard, PartitionTypeID: typeID,
		TypeIDLen: 8, UnitIDLen: 256, T2Timeout: 2500 * time.Millisecond, EpochStart: 1, Validators: validators}
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	return newFixtureOf(t, options{})
}

// bodyOf builds the canonical V3 successor body the fixture's entry is derived from: the committee's members, weights and threshold, the pre-Freeze state
// summary, the change record hash and the pinned amended tuple. Its identity is the record's NextBodyID. Its predecessor is the record's predecessor body
// id, except in the genesis epoch, where the body carries the V1-to-V3 transition hash of the V1 root genesis the record's id is: the two fields differ
// there, and every fixture keeps the distinction so a check that confuses them shows.
func (f *fixture) bodyOf(t *testing.T) {
	t.Helper()
	members := make(trust.WeightSet, len(f.members))
	for i, m := range f.members {
		members[i] = trust.Member{StakingID: m.ID, NodeID: m.ID, ConsensusKey: m.Key, Weight: 1}
	}
	var total uint64 // the body's own threshold is the entry's: quorumweight over its members
	for _, m := range members {
		total += m.Weight
	}
	predecessor := bytes.Clone(f.recordPredecessor)
	if f.epoch < 2 {
		link, err := q3format.Prior{Network: network, Epoch: f.epoch, BodyVersion: 1, Identity: predecessor}.Hash()
		require.NoError(t, err)
		predecessor = link
	}
	if f.bodyPredecessor != nil {
		predecessor = bytes.Clone(f.bodyPredecessor)
	}
	b := q3format.BodyV3{Network: network, Epoch: f.epoch + 1, EarliestActivation: 1, Members: members, RootThreshold: total*2/3 + 1,
		StateSummary: rep(0x22), ChangeRecordHash: rep(0x33), PredecessorHash: predecessor,
		Config: checkpoint.Config(uint64(network), rootGenesisOf(t, f.trusted))}
	f.body, f.bodyHash = b.Encode(), b.Identity()
}

// bodyVariant is another well-formed body of the same chain: a change to the body of the fixture, encoded canonically.
func (f *fixture) bodyVariant(t *testing.T, change func(*q3format.BodyV3)) []byte {
	t.Helper()
	b, err := q3format.DecodeBodyUnchecked(f.body)
	require.NoError(t, err)
	change(&b)
	return b.Encode()
}

// options change the committed state itself, so that everything the quorum signed agrees with it.
type options struct {
	header     []byte                                  // of the frozen block, default one that fits the input record
	conf       func(*types.PartitionDescriptionRecord) // the frozen shard's configuration
	control    func(*handoffstate.ControlState)
	aggregator byte // changes another shard's state, and with it the root
	activation uint64
	scheme2    bool // the handoff out of epoch 2, whose certificates use signing scheme 2
	// body changes the successor body, or the entry that is supposed to derive from it, after it is built: for the opener's body checks.
	body func(*fixture)
	// bodyPredecessor replaces the predecessor hash the body derives, so a fixture can present the other version's form: a test of the binding
	// between the body and the record's predecessor.
	bodyPredecessor []byte
	// recordPredecessor replaces the record's PredecessorBodyID before anything is committed, so a fixture can name a genesis the deployment did not
	// pin (its body derives the link of that other genesis, and only the pin check refuses it).
	recordPredecessor []byte
	// members replaces the committee, so a fixture can build a self-consistent chain of its own, disconnected from the pinned genesis.
	members  []utbchain.Member
	weighted bool // outgoing epoch 2 has weights 2, 1, 1, 1
	sharded  bool // the frozen shard is the half 1 of its partition, so its shard path has a step. No handoff of today has such a shard.
}

// genesisTrustBase is a version 1 genesis trust base, signed by its own members as ubft does.
func genesisTrustBase(t *testing.T, network types.NetworkID, members []utbchain.Member) *types.RootTrustBaseV1 {
	t.Helper()
	var nodes []*types.NodeInfo
	for _, m := range members {
		nodes = append(nodes, &types.NodeInfo{NodeID: m.ID, SigKey: m.Key, Stake: 1})
	}
	tb, err := types.NewTrustBase(network, nodes, types.WithEpochStart(1))
	require.NoError(t, err)
	for _, m := range members {
		require.NoError(t, tb.Sign(m.ID, m.Signer))
	}
	return tb
}

// rootGenesisOf is the root genesis identity: what scheme 2 signatures and the protocol tuple are bound to.
func rootGenesisOf(t *testing.T, tb *types.RootTrustBaseV1) [32]byte {
	t.Helper()
	id, err := tb.Hash(crypto.SHA256)
	require.NoError(t, err)
	return [32]byte(id)
}

func newFixtureOf(t *testing.T, o options) *fixture {
	t.Helper()
	header := o.header
	if header == nil {
		header = defaultHeader()
	}
	f := &fixture{members: o.members, bodyPredecessor: o.bodyPredecessor, recordPredecessor: o.recordPredecessor}
	if f.members == nil {
		f.members = utbchain.Committee(t)
	}
	f.trusted = genesisTrustBase(t, network, f.members)
	f.genesis = build(t, nil, utb.FromProjection(f.trusted))
	f.pins = checkpoint.Pins{GenesisEntryID: entryID(t, f.genesis), ConfigID: checkpoint.Config(uint64(network), rootGenesisOf(t, f.trusted)).Identity()}
	f.previous, f.epoch, f.ordered, f.active = f.genesis, 1, orderedRound, activation
	// the signing configuration of the outgoing epoch as checkStop and the opener resolve it: scheme 1 in genesis and the tuple's scheme from epoch 2,
	// with the pinned root genesis in both (SigningAt), so a scheme-1 handoff still carries the pin the first predecessor must be.
	f.signing = votesig.Config{Scheme: votesig.SchemeLegacy, Network: network, Genesis: rootGenesisOf(t, f.trusted), UTB: true, UTBFinal: true}
	if o.scheme2 {
		if o.members == nil {
			f.previous = newFixture(t).entry // the entry of epoch 2 of the standard committee
		} else {
			f.previous = sign(t, build(t, f.genesis, facts(f.members, 2, 200, rep(0x22))), f.members[:3]...)
		}
		f.epoch, f.ordered, f.active = 2, orderedRound+400, activation+400
		f.signing.Scheme = votesig.SchemeDomainBound
		if o.weighted {
			old := facts(f.members, f.previous.Epoch, f.previous.EpochStart, f.previous.StateHash)
			old.Members[0].Weight, old.Threshold = 2, 4
			f.previous = sign(t, build(t, f.genesis, old), f.members[:3]...)
		}
	}

	if f.recordPredecessor == nil {
		// the first handoff's predecessor is the chain's root genesis, which the deployment pinned; out of epoch 2 it is the V3 body before
		if f.epoch < 2 {
			f.recordPredecessor = f.signing.Genesis[:]
		} else {
			f.recordPredecessor = rep(0x61)
		}
	}

	frozen := word.Keccak(header)
	conf := shardConf(f.members, evmPartition, types.ShardID{}, checkpoint.EVMPartitionType)
	if o.conf != nil {
		o.conf(conf)
	}
	left, right := types.ShardID{}.Split()
	confs := []*types.PartitionDescriptionRecord{conf, shardConf(f.members, 3, left, 7), shardConf(f.members, 3, right, 7)}
	if o.sharded {
		conf.ShardID = right
		confs = append(confs, shardConf(f.members, evmPartition, left, 7))
	}

	// the successor body the record commits: its identity is the record's NextBodyID, and its members, threshold, change record and predecessor are what
	// the endorsed entry has to agree with. Its state summary stays the pre-Freeze one; only the signed entry's state commitment is the descriptor hash.
	f.bodyOf(t)
	if o.body != nil {
		o.body(f)
	}

	f.states = storage.ShardStates{States: map[types.PartitionShardID]*storage.ShardInfo{}, Changed: storage.ShardSet{}}
	var evm *storage.ShardInfo
	for i, c := range confs {
		si, err := storage.NewShardInfo(c, crypto.SHA256, identityfix.Seats(c))
		require.NoError(t, err)
		si.IR = &types.InputRecord{Version: 1, RoundNumber: 81234 + uint64(i), PreviousHash: rep(0x36), Hash: rep(0x37 + byte(i)), SummaryValue: []byte{}, Timestamp: certifiedAt, BlockHash: rep(0x50 + byte(i))}
		if i == 0 {
			si.IR.BlockHash, evm = bytes.Clone(frozen[:]), si
		} else if o.aggregator != 0 {
			si.IR.PreviousHash = rep(o.aggregator)
		}
		f.states.States[types.PartitionShardID{PartitionID: c.PartitionID, ShardID: c.ShardID.Key()}] = si
	}
	trHash, err := evm.TR.Hash()
	require.NoError(t, err)
	f.record = handoffstate.OrderedHandoffRecord{Network: network, Epoch: f.epoch, Attempt: 2, OrderedRound: f.ordered, ActivationRound: f.active,
		PredecessorBodyID: f.recordPredecessor, FrozenID: rep(0x62), NextBodyID: f.bodyHash[:], SuccessorTRHash: trHash, Kind: "commit"}
	f.control = handoffstate.ControlState{Network: network, Epoch: f.epoch, Attempt: 2, OrderedRound: f.ordered, PredecessorBodyID: f.recordPredecessor, Phase: "committed",
		RecordBytes: f.record.Bytes(), PreviousDigest: rep(0x64), FrozenParent: bytes.Clone(frozen[:]), FreezeCompanionHash: rep(0x65)}
	if o.control != nil {
		o.control(&f.control)
	}
	f.states.Control = &f.control
	tree, shardTrees, err := f.states.UnicityTree(crypto.SHA256)
	require.NoError(t, err)
	f.root = tree.RootHash()

	f.desc, err = checkpoint.New(entryID(t, f.previous), f.record, f.root, conf.PartitionID, conf.ShardID, evm.ShardConfHash, evm.IR)
	require.NoError(t, err)
	if o.activation != 0 { // the entry and its descriptor, but not H
		f.desc.ActivationRound = o.activation
	}
	hash, err := f.desc.Hash()
	require.NoError(t, err)
	f.entry = sign(t, build(t, f.previous, facts(f.members, f.epoch+1, f.desc.ActivationRound, hash[:])), f.members[:3]...)

	controlPath, err := tree.Certificate(handoffstate.D4ControlPartition)
	require.NoError(t, err)
	partitionPath, err := tree.Certificate(evmPartition)
	require.NoError(t, err)
	shardPath, err := shardTrees[evmPartition].Certificate(conf.ShardID)
	require.NoError(t, err)
	raw, err := f.desc.Encode()
	require.NoError(t, err)
	endorsers := f.members[1:]
	if o.weighted {
		endorsers = []utbchain.Member{f.members[0], f.members[2], f.members[3]}
	}
	f.evidence = checkpoint.Evidence{Descriptor: raw, Body: f.body, Config: conf, InputRecord: evm.IR, TRHash: trHash, ShardTree: shardPath,
		UnicityTree: partitionPath, Header: header,
		Commit: handoff.OldCommitProof{Profile: handoffstate.D4Profile, Record: f.record, Control: f.control, ControlPath: controlPath,
			CommitQC:    f.commitQC(t, nil, f.ordered, certifiedAt+7, f.members[:3]...),
			Endorsement: f.commitQC(t, f.entry, f.ordered+2, certifiedAt+20, endorsers...)}}
	return f
}

// commitQC commits sealed. For a suffix certificate, entry adds the endorsement by that certificate's voters.
func (f *fixture) commitQC(t *testing.T, entry *types.RootTrustBaseV2, sealed, stamp uint64, signers ...utbchain.Member) *rctypes.QuorumCert {
	t.Helper()
	vote := &rctypes.RoundInfo{Version: 1, RoundNumber: sealed + 1, ParentRoundNumber: sealed, Epoch: f.epoch, Timestamp: stamp, CurrentRootHash: f.root}
	seal := &types.UnicitySeal{Version: 1, NetworkID: network, RootChainRoundNumber: sealed, Epoch: f.epoch, Timestamp: stamp, Hash: f.root}
	if f.tweak != nil {
		f.tweak(vote, seal)
	}
	voteHash, err := vote.Hash(crypto.SHA256)
	require.NoError(t, err)
	seal.PreviousHash = voteHash
	qc := &rctypes.QuorumCert{VoteInfo: vote, LedgerCommitInfo: seal, Envelope: votesig.EnvelopeUTBFinal}
	if entry != nil {
		unsigned, err := entry.SigBytes()
		require.NoError(t, err)
		qc.UTB = &rctypes.UTBCertificate{Unsigned: unsigned, Signatures: signatures(t, unsigned, signers...)}
	}
	var preimage []byte
	if f.signing.Scheme == votesig.SchemeDomainBound {
		info := votesig.VoteInfo{Epoch: vote.Epoch, Round: vote.RoundNumber, Parent: vote.ParentRoundNumber, Exec: [32]byte(vote.CurrentRootHash), Timestamp: vote.Timestamp}
		h, err := f.signing.VoteInfoHash(info)
		require.NoError(t, err)
		seal.PreviousHash, qc.Scheme = h[:], votesig.SchemeDomainBound
		preimage, err = f.signing.VotePreimage(info, votesig.Commit{Hash: seal.Hash, Round: seal.RootChainRoundNumber})
		require.NoError(t, err)
	}
	message, err := seal.SigBytes()
	require.NoError(t, err)
	if preimage != nil {
		qc.Signatures = signatures(t, preimage, signers...)
		if seal.RootChainRoundNumber != 0 {
			qc.SealSignatures = signatures(t, message, signers...)
		}
	} else {
		qc.Signatures = signatures(t, message, signers...)
	}
	return qc
}

func signatures(t *testing.T, message []byte, signers ...utbchain.Member) map[string]hex.Bytes {
	t.Helper()
	out := map[string]hex.Bytes{}
	for _, m := range signers {
		sig, err := m.Signer.SignBytes(message)
		require.NoError(t, err)
		out[m.ID] = sig
	}
	return out
}

func rlpHead(short, long byte, n int) []byte {
	if n <= 55 {
		return []byte{short + byte(n)}
	}
	if n < 256 {
		return []byte{long, byte(n)}
	}
	return []byte{long + 1, byte(n >> 8), byte(n)}
}

func rlpString(b []byte) []byte {
	if len(b) == 1 && b[0] < 0x80 {
		return b
	}
	return append(rlpHead(0x80, 0xb8, len(b)), b...)
}

func rlpList(items ...[]byte) []byte {
	var payload []byte
	for _, b := range items {
		payload = append(payload, rlpString(b)...)
	}
	return append(rlpHead(0xc0, 0xf8, len(payload)), payload...)
}

func rlpNumber(v uint64) []byte {
	var b []byte
	for ; v > 0; v >>= 8 {
		b = append([]byte{byte(v)}, b...)
	}
	return b
}

func defaultHeader() []byte { return header(rep(0x37), blockNumber, blockTime) }

// header is a Cancun header with the given state root, number and time.
func header(stateRoot []byte, number, when uint64) []byte {
	return headerWithParent(rep(0x71), stateRoot, number, when)
}

func headerWithParent(parent, stateRoot []byte, number, when uint64) []byte {
	return rlpList(headerFields(parent, stateRoot, number, when)...)
}

func headerFields(parent, stateRoot []byte, number, when uint64) [][]byte {
	return [][]byte{parent, rep(0x72), bytes.Repeat([]byte{0x73}, 20), stateRoot, rep(0x74), rep(0x75), make([]byte, 256), nil, rlpNumber(number),
		rlpNumber(30_000_000), rlpNumber(21_000), rlpNumber(when), nil, rep(0x76), make([]byte, 8), rlpNumber(7), rep(0x77), nil, nil, rep(0x78)}
}
