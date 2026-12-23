package cmd

import (
	"bytes"
	"context"
	"crypto"
	"math/big"
	"sync"
	"testing"

	gethtypes "github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/rlp"
	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/archive"
	q3format "github.com/unicitynetwork/bft-core/core/epoch/format"
	observation "github.com/unicitynetwork/bft-core/core/epoch/observation"
	"github.com/unicitynetwork/bft-core/core/epoch/runtime"
	epochtrust "github.com/unicitynetwork/bft-core/core/epoch/trust"
	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	"github.com/unicitynetwork/bft-core/evm/engineapi"
	"github.com/unicitynetwork/bft-core/evm/rootinput"
	evmroot "github.com/unicitynetwork/bft-core/evm/rootmodel"
	"github.com/unicitynetwork/bft-core/internal/testutils/q3fixture"
	"github.com/unicitynetwork/bft-go-base/types"
)

const (
	pinBlockNumber    = 140
	pinOtherPartition = types.PartitionID(7)
)

// pinGeneration is a generation with the committing-vote endorsement whose roots have activated epoch 2. Its EVM shard has a certified block in each
// epoch. Everything is encoded, as an operator has it: the release's trust base and shard configuration, the activation of epoch 2, and the
// certificate and technical record of block pinBlockNumber, certified in epoch 2. evidence and exported are what a node that executed the block
// retains for it: the header, the root input and the pair that authorized it, and the pair binding.
type pinGeneration struct {
	trustBase, conf, activation []byte
	uc, tr, evidence, exported  []byte
	body                        [32]byte // of epoch 2
	executionGenesis            [32]byte
}

var pinGenerationOnce struct {
	sync.Mutex
	made *pinGeneration
}

// loadPinGeneration builds the generation once: a client and the pin that a test checks against it must be of the same one.
func loadPinGeneration(t *testing.T) *pinGeneration {
	t.Helper()
	pinGenerationOnce.Lock()
	defer pinGenerationOnce.Unlock()
	if pinGenerationOnce.made != nil {
		return pinGenerationOnce.made
	}
	encode := func(v any) []byte {
		raw, err := types.Cbor.Marshal(v)
		require.NoError(t, err)
		return raw
	}
	f := q3fixture.New(t, q3fixture.Options{UTB: true, Assignment: true, PeerEVM: true, CertifiedBlock: true, SignedBy: 4,
		ExtraShards: []q3fixture.ExtraShard{{Partition: pinOtherPartition, Validators: 1}}})
	entry := f.History.Tip()
	g := &pinGeneration{trustBase: encode(f.Old), conf: encode(f.ShardConf), body: entry.BodyID(), executionGenesis: [32]byte(bytes.Repeat([]byte{0x55}, 32))}
	var err error
	g.activation, err = q3active.EncodeBundle(q3active.Bundle{Envelope: f.EnvelopeBytes, Snapshot: f.Snapshot, Candidate: f.Candidate})
	require.NoError(t, err)

	// the parent, certified in epoch 2: its certificate and technical record authorize the pinned block
	frozen := f.Snapshot.ShardInfo[0].IR
	record := func(round, stamp uint64, previous, state, block []byte) types.InputRecord {
		return types.InputRecord{Version: 1, RoundNumber: round, Epoch: f.Successor.Epoch, PreviousHash: previous, Hash: state, BlockHash: block, SummaryValue: []byte{}, Timestamp: stamp}
	}
	parentHash, parentState := bytes.Repeat([]byte{0x61}, 32), bytes.Repeat([]byte{0x62}, 32)
	authorizing := f.SuccessorCertificate(t, entry.Start()+2, record(f.Snapshot.ShardInfo[0].IRTR.Round+1, f.Snapshot.Block.Timestamp, frozen.Hash, parentState, parentHash))

	// the root input that a validator derives from that pair, with the history it followed from the genesis
	conf, err := epochtrust.Activate(f.Successor, entry.Start())
	require.NoError(t, err)
	confHash, err := conf.Hash(crypto.SHA256)
	require.NoError(t, err)
	observed, err := rootinput.AuthenticateHistoricalObservationV2(context.Background(), observation.ObservationContextV2{NetworkID: f.Old.NetworkID,
		PartitionID: conf.PartitionID, ShardID: conf.ShardID, ShardConfHash: confHash, RootEpoch: 2, TrustBases: staticTrustBases{entry.Projection()}},
		&authorizing.UC, &authorizing.Technical)
	require.NoError(t, err)
	tr := authorizing.Technical
	input := evmroot.RootInputV2{Version: observation.ProfileVersionV2, NetworkID: uint64(f.Old.NetworkID), PartitionID: uint64(conf.PartitionID), ShardID: conf.ShardID.Bytes(),
		Round: tr.Round, CertifiedEpoch: authorizing.UC.InputRecord.Epoch, AuthorizedEpoch: tr.Epoch, ParentHash: parentHash, Origin: observed.Origin(),
		TE:           observation.TechnicalRecord{Round: tr.Round, Epoch: tr.Epoch, Leader: tr.Leader, StatHash: tr.StatHash, FeeHash: tr.FeeHash},
		B1UpdateHash: bytes.Repeat([]byte{0x63}, 32), RootRecordsHash: bytes.Repeat([]byte{0x64}, 32)}
	rootInput := input.Encode()
	derived, err := observed.CertifiedInput([32]byte(parentHash), rootInput)
	require.NoError(t, err)

	state := bytes.Repeat([]byte{0x65}, 32)
	header := &gethtypes.Header{Number: big.NewInt(pinBlockNumber), Difficulty: new(big.Int), Time: 1, ParentHash: [32]byte(parentHash), Root: [32]byte(state), Extra: derived.Commitment[:]}
	hash := header.Hash()
	pair := engineapi.NewPairConfig(uint64(f.Old.NetworkID), f.History.Genesis(), g.executionGenesis, func(epoch uint64) (q3format.Entry, bool) {
		e, err := f.History.ForEpoch(epoch)
		return e, err == nil
	})
	admission, err := pair.ImportAdmission(derived, [32]byte(parentHash), pinBlockNumber-1, hash)
	require.NoError(t, err)
	g.exported = admission.PairBinding
	headerRaw, err := rlp.EncodeToBytes(header)
	require.NoError(t, err)
	g.evidence, err = (archive.BaseEvidence{Header: headerRaw, RootInput: rootInput, UC: encode(&authorizing.UC), TR: encode(&authorizing.Technical)}).Encode()
	require.NoError(t, err)

	certified := f.SuccessorCertificate(t, entry.Start()+4, record(tr.Round, authorizing.UC.UnicitySeal.Timestamp, parentState, state, hash[:]))
	g.uc, g.tr = encode(&certified.UC), encode(&certified.Technical)
	pinGenerationOnce.made = g
	return g
}

func (g *pinGeneration) genesis(t *testing.T) *types.RootTrustBaseV1 {
	t.Helper()
	return decodePin[types.RootTrustBaseV1](t, g.trustBase)
}

func (g *pinGeneration) shardConf(t *testing.T) *types.PartitionDescriptionRecord {
	t.Helper()
	return decodePin[types.PartitionDescriptionRecord](t, g.conf)
}

func (g *pinGeneration) pin(t *testing.T) (*types.UnicityCertificate, *certification.TechnicalRecord) {
	t.Helper()
	return decodePin[types.UnicityCertificate](t, g.uc), decodePin[certification.TechnicalRecord](t, g.tr)
}

func (g *pinGeneration) bundle(t *testing.T) q3active.Bundle {
	t.Helper()
	b, _, err := q3active.DecodeBundle(g.activation)
	require.NoError(t, err)
	return b
}

func decodePin[T any](t *testing.T, raw []byte) *T {
	t.Helper()
	v := new(T)
	require.NoError(t, types.Cbor.Unmarshal(raw, v))
	return v
}
