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
type trustAt func(ctx context.Context, epoch uint64) (*types.RootTrustBaseV1, error)

func findLastSignedUC(ctx context.Context, rpc ethExecution, root, signer string, epoch uint64, trust trustAt) (*signedUCView, error) {
	var latest signedUCBlock
	if err := rpc.call(ctx, "eth_getBlockByNumber", []any{"latest", false}, &latest); err != nil {
		return nil, err
	}
	for i, n := 0, uint64(latest.Number); i < 12 && n > 0; i, n = i+1, n-1 {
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
	trust, err := certificateTrust(ctx, root, uc.UnicitySeal.Epoch, trustAtFn)
	if err != nil {
		return nil, err
	}
	conf, h, err := certificateShardConf(ctx, root, &uc)
	if err != nil {
		return nil, err
	}
	if err := uc.Verify(quorumweight.Checked(trust), crypto.SHA256, conf.PartitionID, conf.ShardID, h); err != nil {
		return nil, fmt.Errorf("verify UC for %s: %w", child.Parent, err)
	}
	if !sealSignedBy(uc.UnicitySeal, trust, signer) {
		return nil, nil
	}
	return &signedUCView{Block: child.Parent, RootEpoch: uc.UnicitySeal.Epoch, RootRound: uc.UnicitySeal.RootChainRoundNumber,
		ShardEpoch: uc.InputRecord.Epoch, ShardRound: uc.InputRecord.RoundNumber, Signer: signer, ShardConfHash: h}, nil
}

// certificateShardConf fetches the shard configuration the certificate commits. An ordinary certificate commits the configuration of its
// own shard epoch. The companion certificate of a handoff block is sealed in the new root epoch and commits the successor epoch's
// configuration, so when the own epoch's configuration does not hash to the committed value the next epoch's is tried. Nothing is relaxed:
// the caller still verifies the certificate against the hash of the returned configuration, and a configuration that matches neither is an error.
func certificateShardConf(ctx context.Context, root string, uc *types.UnicityCertificate) (*types.PartitionDescriptionRecord, []byte, error) {
	fetch := func(epoch uint64) (*types.PartitionDescriptionRecord, []byte, error) {
		var conf types.PartitionDescriptionRecord
		if err := firstPost(ctx, []string{root}, "/api/v1/q3/shard-conf", q3ShardConfRequest{Partition: 8, Epoch: epoch}, &conf); err != nil {
			return nil, nil, err
		}
		h, err := conf.Hash(crypto.SHA256)
		return &conf, h, err
	}
	conf, h, err := fetch(uc.InputRecord.Epoch)
	if err != nil || bytes.Equal(h, uc.ShardConfHash) || uc.InputRecord.Epoch == math.MaxUint64 {
		return conf, h, err
	}
	if next, nh, err := fetch(uc.InputRecord.Epoch + 1); err == nil && bytes.Equal(nh, uc.ShardConfHash) {
		return next, nh, nil
	}
	return conf, h, nil
}

// certificateTrust is the trust base a certificate is verified with: the caller's derived one when it has one, else what the root serves.
func certificateTrust(ctx context.Context, root string, epoch uint64, trustAtFn trustAt) (*types.RootTrustBaseV1, error) {
	if trustAtFn != nil {
		return trustAtFn(ctx, epoch)
	}
	return fetchTrustBase(ctx, root, epoch)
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
