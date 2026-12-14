package evmstatetest

import (
	"context"
	"errors"
	"math/big"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/rpc"
	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/evm/pos/state"
)

// ProofRPC serves real proofs for a single visible block. available decides which numbered requests can read state.
// The returned function reports whether the server has supplied a proof for a slot.
func ProofRPC(t testing.TB, source evmstate.ProofSource, block common.Hash, available func(int32) bool) (*rpc.Client, func([32]byte) bool) {
	t.Helper()
	reader := &proofRPC{source: source, block: block, available: available}
	server := rpc.NewServer()
	require.NoError(t, server.RegisterName("eth", reader))
	client := rpc.DialInProc(server)
	t.Cleanup(server.Stop)
	t.Cleanup(client.Close)
	return client, func(slot [32]byte) bool {
		_, served := reader.provedSlots.Load(slot)
		return served
	}
}

type proofRPC struct {
	source      evmstate.ProofSource
	block       common.Hash
	available   func(int32) bool
	reads       atomic.Int32
	provedSlots sync.Map // [32]byte -> struct{}
}

type missingProofBlock struct{}

func (missingProofBlock) Error() string  { return "block not found" }
func (missingProofBlock) ErrorCode() int { return -32001 }

type storageProof struct {
	Key   *hexutil.Big    `json:"key"`
	Value *hexutil.Big    `json:"value"`
	Proof []hexutil.Bytes `json:"proof"`
}

type accountProof struct {
	AccountProof []hexutil.Bytes `json:"accountProof"`
	StorageProof []storageProof  `json:"storageProof"`
}

func (s *proofRPC) GetBlockByHash(hash common.Hash, _ bool) map[string]common.Hash {
	if hash != s.block {
		return nil
	}
	return map[string]common.Hash{"hash": hash}
}

func (s *proofRPC) BlockNumber() hexutil.Uint64 { return 1 }

func (s *proofRPC) GetProof(ctx context.Context, address common.Address, keys []common.Hash, at rpc.BlockNumberOrHash) (accountProof, error) {
	if hash, ok := at.Hash(); !ok || hash != s.block {
		return accountProof{}, errors.New("proof request changed the certified block")
	}
	if !s.available(s.reads.Add(1)) {
		return accountProof{}, missingProofBlock{}
	}
	slots := make([][32]byte, len(keys))
	for i, key := range keys {
		slots[i] = key
	}
	account, proofs, err := s.source.Proof(ctx, address, slots)
	if err != nil {
		return accountProof{}, err
	}
	out := accountProof{AccountProof: encNodes(account), StorageProof: make([]storageProof, len(proofs))}
	for i, proof := range proofs {
		out.StorageProof[i] = storageProof{Key: (*hexutil.Big)(new(big.Int).SetBytes(keys[i][:])),
			Value: (*hexutil.Big)(new(big.Int).SetBytes(proof.Value[:])), Proof: encNodes(proof.Proofs)}
		s.provedSlots.Store(slots[i], struct{}{})
	}
	return out, nil
}

func encNodes(proof [][]byte) []hexutil.Bytes {
	out := make([]hexutil.Bytes, len(proof))
	for i, node := range proof {
		out[i] = node
	}
	return out
}
