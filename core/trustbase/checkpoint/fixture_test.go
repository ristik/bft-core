package checkpoint_test

import (
	"bytes"
	"crypto"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/encoding/word"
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
	genesis  *types.RootTrustBaseV2
	entry    *types.RootTrustBaseV2 // signed by the first three members
	record   handoffstate.OrderedHandoffRecord
	control  handoffstate.ControlState
	states   storage.ShardStates
	root     []byte
	evidence checkpoint.Evidence
	desc     checkpoint.Descriptor
}

func (f *fixture) trust() checkpoint.Trust {
	return checkpoint.Trust{Profile: checkpoint.Checkpoint, Previous: f.genesis, Entry: f.entry, Signing: votesig.Config{Scheme: votesig.SchemeLegacy, Network: network, UTB: true}}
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

// options change the committed state itself, so that everything the quorum signed agrees with it.
type options struct {
	header     []byte                                  // of the frozen block, default one that fits the input record
	conf       func(*types.PartitionDescriptionRecord) // the frozen shard's configuration
	control    func(*handoffstate.ControlState)
	aggregator byte // changes another shard's state, and with it the root
	activation uint64
}

func newFixtureOf(t *testing.T, o options) *fixture {
	t.Helper()
	header := o.header
	if header == nil {
		header = defaultHeader()
	}
	marker := checkpoint.GenesisStateHash()
	f := &fixture{members: utbchain.Committee(t)}
	f.genesis = build(t, nil, facts(f.members, 1, 1, marker[:]))

	frozen := word.Keccak(header)
	conf := shardConf(f.members, evmPartition, types.ShardID{}, checkpoint.EVMPartitionType)
	if o.conf != nil {
		o.conf(conf)
	}
	left, right := types.ShardID{}.Split()
	confs := []*types.PartitionDescriptionRecord{conf, shardConf(f.members, 3, left, 7), shardConf(f.members, 3, right, 7)}

	f.states = storage.ShardStates{States: map[types.PartitionShardID]*storage.ShardInfo{}, Changed: storage.ShardSet{}}
	var evm *storage.ShardInfo
	for i, c := range confs {
		si, err := storage.NewShardInfo(c, crypto.SHA256)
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
	f.record = handoffstate.OrderedHandoffRecord{Network: network, Epoch: 1, Attempt: 2, OrderedRound: orderedRound, ActivationRound: activation,
		PredecessorBodyID: rep(0x61), FrozenID: rep(0x62), NextBodyID: rep(0x63), SuccessorTRHash: trHash, Kind: "commit"}
	f.control = handoffstate.ControlState{Network: network, Epoch: 1, Attempt: 2, OrderedRound: orderedRound, PredecessorBodyID: rep(0x61), Phase: "committed",
		RecordBytes: f.record.Bytes(), PreviousDigest: rep(0x64), FrozenParent: bytes.Clone(frozen[:])}
	if o.control != nil {
		o.control(&f.control)
	}
	f.states.Control = &f.control
	tree, shardTrees, err := f.states.UnicityTree(crypto.SHA256)
	require.NoError(t, err)
	f.root = tree.RootHash()

	f.desc, err = checkpoint.New(entryID(t, f.genesis), f.record, f.root, conf.PartitionID, types.ShardID{}, evm.ShardConfHash, evm.IR)
	require.NoError(t, err)
	if o.activation != 0 { // the entry and its descriptor, but not H
		f.desc.ActivationRound = o.activation
	}
	hash, err := f.desc.Hash()
	require.NoError(t, err)
	f.entry = sign(t, build(t, f.genesis, facts(f.members, 2, f.desc.ActivationRound, hash[:])), f.members[:3]...)

	controlPath, err := tree.Certificate(handoffstate.D4ControlPartition)
	require.NoError(t, err)
	partitionPath, err := tree.Certificate(evmPartition)
	require.NoError(t, err)
	shardPath, err := shardTrees[evmPartition].Certificate(types.ShardID{})
	require.NoError(t, err)
	raw, err := f.desc.Encode()
	require.NoError(t, err)
	f.evidence = checkpoint.Evidence{Descriptor: raw, Config: conf, InputRecord: evm.IR, TRHash: trHash, ShardTree: shardPath, UnicityTree: partitionPath, Header: header,
		Commit: handoff.OldCommitProof{Profile: handoffstate.D4Profile, Record: f.record, Control: f.control, ControlPath: controlPath,
			CommitQC: f.commitQC(t, f.entry, orderedRound, certifiedAt+7, f.members[:3]...)}}
	return f
}

// commitQC is the old quorum's certificate of the round after sealed, which commits sealed, with the endorsement of entry by the same signers.
func (f *fixture) commitQC(t *testing.T, entry *types.RootTrustBaseV2, sealed, stamp uint64, signers ...utbchain.Member) *rctypes.QuorumCert {
	t.Helper()
	vote := &rctypes.RoundInfo{Version: 1, RoundNumber: sealed + 1, ParentRoundNumber: sealed, Epoch: 1, Timestamp: stamp, CurrentRootHash: f.root}
	voteHash, err := vote.Hash(crypto.SHA256)
	require.NoError(t, err)
	seal := &types.UnicitySeal{Version: 1, NetworkID: network, RootChainRoundNumber: sealed, Epoch: 1, Timestamp: stamp, Hash: f.root, PreviousHash: voteHash}
	message, err := seal.SigBytes()
	require.NoError(t, err)
	unsigned, err := entry.SigBytes()
	require.NoError(t, err)
	qc := &rctypes.QuorumCert{VoteInfo: vote, LedgerCommitInfo: seal, Signatures: map[string]hex.Bytes{}, Envelope: votesig.EnvelopeUTB,
		UTB: &rctypes.UTBCertificate{Unsigned: unsigned, Signatures: map[string]hex.Bytes{}}}
	for _, m := range signers {
		qc.Signatures[m.ID], err = m.Signer.SignBytes(message)
		require.NoError(t, err)
		qc.UTB.Signatures[m.ID], err = m.Signer.SignBytes(unsigned)
		require.NoError(t, err)
	}
	return qc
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
	return rlpList(rep(0x71), rep(0x72), bytes.Repeat([]byte{0x73}, 20), stateRoot, rep(0x74), rep(0x75), make([]byte, 256), nil, rlpNumber(number),
		rlpNumber(30_000_000), rlpNumber(21_000), rlpNumber(when), nil, rep(0x76), make([]byte, 8), rlpNumber(7), rep(0x77), nil, nil, rep(0x78))
}
