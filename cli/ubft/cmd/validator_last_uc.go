package cmd

import (
	"bytes"
	"context"
	"crypto"
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/spf13/cobra"
	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	"github.com/unicitynetwork/bft-core/core/quorumweight"
	"github.com/unicitynetwork/bft-go-base/types"
)

// This is an observation on a validator's local, synced root and execution
// node. Verify both the complete UC and any signature attributed to a named root.
func validatorLastUCCmd() *cobra.Command {
	var execution, root, signer, blockHash string
	var epoch uint64
	cmd := &cobra.Command{
		Use:   "last-signed-uc",
		Short: "Find a verified UC for the newest or a specified execution block",
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx, cancel := context.WithTimeout(cmd.Context(), 12*time.Second)
			defer cancel()
			rpc := ethExecution{url: execution, client: &http.Client{Timeout: 3 * time.Second}}
			var observed *signedUCView
			var err error
			if cmd.Flags().Changed("block-hash") {
				var hash common.Hash
				if err := hash.UnmarshalText([]byte(blockHash)); err != nil || hash == (common.Hash{}) {
					return fmt.Errorf("invalid execution block hash %q", blockHash)
				}
				observed, err = findSignedUCForBlock(ctx, rpc, root, signer, epoch, hash, nil)
			} else {
				observed, err = findLastSignedUC(ctx, rpc, root, signer, epoch, nil)
			}
			if err != nil {
				return err
			}
			return json.NewEncoder(cmd.OutOrStdout()).Encode(observed)
		},
	}
	cmd.Flags().StringVar(&execution, "execution", "", "local execution RPC")
	cmd.Flags().StringVar(&root, "root-rpc", "", "local verified root RPC")
	cmd.Flags().StringVar(&signer, "signer", "", "local root node ID")
	cmd.Flags().Uint64Var(&epoch, "epoch", 0, "only observe UCs from this root epoch")
	cmd.Flags().StringVar(&blockHash, "block-hash", "", "find the UC certifying this exact execution block")
	for _, flag := range []string{"execution", "root-rpc"} {
		_ = cmd.MarkFlagRequired(flag)
	}
	return cmd
}

type signedUCView struct {
	Block      common.Hash `json:"blockHash"`
	RootEpoch  uint64      `json:"rootEpoch"`
	RootRound  uint64      `json:"rootRound"`
	ShardEpoch uint64      `json:"shardEpoch"`
	ShardRound uint64      `json:"shardRound"`
	Signer     string      `json:"signer"`
	// ShardConfHash is the shard configuration hash the certificate commits: the configuration of the certificate's shard epoch, which
	// the UC was verified with. `validator exit --check-stop` reads that configuration and binds it with this hash before it says the
	// validator's shard node is not in it.
	ShardConfHash []byte `json:"shardConfHash"`
}

type signedUCBlock struct {
	Hash   common.Hash    `json:"hash"`
	Parent common.Hash    `json:"parentHash"`
	Number hexutil.Uint64 `json:"number"`
}

// trustAt is where a certificate's trust base comes from. `last-signed-uc` passes nil and takes the root's served one; the leaving check passes
// the chain it derived from its installed file, so a substituted endpoint cannot mint a certificate for it.
type trustAt func(ctx context.Context, seal *types.UnicitySeal) (*types.RootTrustBaseV1, error)

func findLastSignedUC(ctx context.Context, rpc ethExecution, root, signer string, epoch uint64, trust trustAt) (*signedUCView, error) {
	return findSignedUCWithin(ctx, rpc, root, signer, epoch, trust, 12)
}

// findSignedUCWithin is findLastSignedUC over the latest `blocks` blocks.
func findSignedUCWithin(ctx context.Context, rpc ethExecution, root, signer string, epoch uint64, trust trustAt, blocks int) (*signedUCView, error) {
	var latest signedUCBlock
	if err := rpc.call(ctx, "eth_getBlockByNumber", []any{"latest", false}, &latest); err != nil {
		return nil, err
	}
	for i, n := 0, uint64(latest.Number); i < blocks && n > 0; i, n = i+1, n-1 {
		var child signedUCBlock
		if err := rpc.call(ctx, "eth_getBlockByNumber", []any{hexutil.Uint64(n), false}, &child); err != nil || child.Hash == (common.Hash{}) {
			continue
		}
		observed, err := verifyParentUC(ctx, rpc, root, signer, epoch, child, trust)
		if observed != nil || err != nil {
			return observed, err
		}
	}
	return nil, nil
}

// The execution block following the requested block carries its UC in the
// seal companion. Only use that witness if the canonical child names this hash.
func findSignedUCForBlock(ctx context.Context, rpc ethExecution, root, signer string, epoch uint64, hash common.Hash, trust trustAt) (*signedUCView, error) {
	var block, child signedUCBlock
	if err := rpc.call(ctx, "eth_getBlockByHash", []any{hash, false}, &block); err != nil {
		return nil, err
	}
	if block.Hash != hash || block.Number == math.MaxUint64 {
		return nil, nil
	}
	if err := rpc.call(ctx, "eth_getBlockByNumber", []any{block.Number + 1, false}, &child); err != nil {
		return nil, err
	}
	if child.Hash == (common.Hash{}) || child.Number != block.Number+1 || child.Parent != hash {
		return nil, nil
	}
	return verifyParentUC(ctx, rpc, root, signer, epoch, child, trust)
}

func verifyParentUC(ctx context.Context, rpc ethExecution, root, signer string, epoch uint64, child signedUCBlock, trustAtFn trustAt) (*signedUCView, error) {
	var result struct {
		Companion struct {
			Witnesses []hexutil.Bytes `json:"witnesses"`
		} `json:"companion"`
	}
	if err := rpc.call(ctx, "unicity_getSealCompanionV1", []any{child.Hash}, &result); err != nil || len(result.Companion.Witnesses) == 0 {
		return nil, nil
	}
	var uc types.UnicityCertificate
	if err := types.Cbor.Unmarshal(result.Companion.Witnesses[0], &uc); err != nil || uc.InputRecord == nil || uc.UnicitySeal == nil {
		return nil, nil
	}
	if epoch != 0 && uc.UnicitySeal.Epoch != epoch {
		return nil, nil
	}
	_, signed := uc.UnicitySeal.Signatures[signer]
	if (signer != "" && !signed) || !bytes.Equal(uc.InputRecord.BlockHash, child.Parent[:]) {
		return nil, nil
	}
	trust, err := certificateTrust(ctx, root, uc.UnicitySeal, trustAtFn)
	if err != nil {
		return nil, err
	}
	confEpoch, err := certificateConfEpoch(&uc, result.Companion.Witnesses)
	if err != nil {
		return nil, err
	}
	h, err := certificateShardConf(ctx, root, confEpoch)
	if err != nil {
		return nil, err
	}
	if err := quorumweight.VerifyUC(&uc, trust, crypto.SHA256, evmPartition, types.ShardID{}, h); err != nil {
		return nil, fmt.Errorf("verify UC for %s: %w", child.Parent, err)
	}
	if !sealSignedBy(uc.UnicitySeal, trust, signer) {
		return nil, nil
	}
	return &signedUCView{Block: child.Parent, RootEpoch: uc.UnicitySeal.Epoch, RootRound: uc.UnicitySeal.RootChainRoundNumber,
		ShardEpoch: uc.InputRecord.Epoch, ShardRound: uc.InputRecord.RoundNumber, Signer: signer, ShardConfHash: h}, nil
}

// certificateConfEpoch is the epoch of the shard configuration the certificate commits. An ordinary certificate commits the configuration of its
// own shard epoch. The companion of a handoff or recovery block can commit a later one while keeping the frozen parent's input record, so the
// epoch is the one in the companion's technical record, once that record hashes to the certificate's TRHash. Without a technical record the
// input record's epoch stands.
func certificateConfEpoch(uc *types.UnicityCertificate, witnesses []hexutil.Bytes) (uint64, error) {
	if len(witnesses) < 2 {
		return uc.InputRecord.Epoch, nil
	}
	var tr certification.TechnicalRecord
	if err := types.Cbor.Unmarshal(witnesses[1], &tr); err != nil {
		return 0, err
	}
	if err := tr.HashMatches(uc.TRHash); err != nil {
		return 0, fmt.Errorf("verify the companion technical record: %w", err)
	}
	return tr.Epoch, nil
}

// certificateShardConf fetches the configuration of that epoch for the fixed EVM partition and returns its hash. A reply for another epoch,
// partition or shard is refused; the caller verifies the certificate against this hash.
func certificateShardConf(ctx context.Context, root string, epoch uint64) ([]byte, error) {
	var conf types.PartitionDescriptionRecord
	if err := firstPost(ctx, []string{root}, "/api/v1/q3/shard-conf", q3ShardConfRequest{Partition: uint32(evmPartition), Epoch: epoch}, &conf); err != nil {
		return nil, err
	}
	if conf.Epoch != epoch || conf.PartitionID != evmPartition || conf.ShardID.Key() != (types.ShardID{}).Key() {
		return nil, fmt.Errorf("the root served partition %d shard %s epoch %d for the configuration of epoch %d", conf.PartitionID, conf.ShardID, conf.Epoch, epoch)
	}
	return conf.Hash(crypto.SHA256)
}

// certificateTrust is the trust base a certificate is verified with: the caller's derived one when it has one, else what the root serves.
func certificateTrust(ctx context.Context, root string, seal *types.UnicitySeal, trustAtFn trustAt) (*types.RootTrustBaseV1, error) {
	if trustAtFn != nil {
		return trustAtFn(ctx, seal)
	}
	return fetchTrustBase(ctx, root, seal.Epoch)
}

func sealSignedBy(seal *types.UnicitySeal, trust types.RootTrustBase, signer string) bool {
	if signer == "" {
		return true
	}
	signature, ok := seal.Signatures[signer]
	if !ok {
		return false
	}
	message, err := seal.SigBytes()
	if err != nil {
		return false
	}
	_, err = trust.VerifySignature(message, signature, signer)
	return err == nil
}

// The upper bound is the next committee's start, if authenticated. The certified shard input may come from an earlier epoch.
func sealInEpoch(seal *types.UnicitySeal, network types.NetworkID, start, end uint64) bool {
	return seal.NetworkID == network && seal.RootChainRoundNumber >= start && (end == 0 || seal.RootChainRoundNumber < end)
}
