package cmd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/spf13/cobra"
	"github.com/unicitynetwork/bft-core/core/archive"
	q3active "github.com/unicitynetwork/bft-core/core/epoch/runtime"
	"github.com/unicitynetwork/bft-core/evm/archive/seed"
	"github.com/unicitynetwork/bft-core/evm/archive/wiring"
	"github.com/unicitynetwork/bft-go-base/types"
)

// baseAdmissionFlags are the inputs of the file that `checkpoint-import --admission` takes. The evidence is untrusted, the others are the node's own.
type baseAdmissionFlags struct {
	evidence, genesis, b1Profile string
	layout                       uint64
}

func (f *baseAdmissionFlags) add(cmd *cobra.Command) {
	cmd.Flags().StringVar(&f.evidence, "base-evidence", "", "the pinned block's evidence (`seed export --base-evidence`): also writes <out>.admission.json, for the execution client's checkpoint-import --admission. Needs --genesis")
	cmd.Flags().StringVar(&f.genesis, "genesis", "", "with --base-evidence: the node's finalized execution genesis, as for the shard node")
	cmd.Flags().StringVar(&f.b1Profile, "b1-profile", "", "with --base-evidence: the deployment's b1 profile, as for the shard node")
	cmd.Flags().Uint64Var(&f.layout, "registry-layout", 1, "with --base-evidence: the registry layout of the genesis, as for the shard node")
}

// admission is the file's content for a verified pin: the binding and witnesses for the pinned block, from this node's own verification.
func (f *baseAdmissionFlags) admission(ctx context.Context, rp *seed.RestorePin, uc *types.UnicityCertificate, genesis *types.RootTrustBaseV1, read func(uint64) ([]byte, error),
	conf *types.PartitionDescriptionRecord) ([]byte, error) {
	if f.genesis == "" {
		return nil, errors.New("--base-evidence needs --genesis: the binding names the node's own execution genesis")
	}
	raw, err := seed.ReadFileBounded(f.evidence, archive.MaxBaseEvidenceBytes)
	if err != nil {
		return nil, fmt.Errorf("reading --base-evidence: %w", err)
	}
	evidence, err := archive.DecodeBaseEvidence(raw)
	if err != nil {
		return nil, err
	}
	executionGenesis, err := f.executionGenesis(genesis, conf)
	if err != nil {
		return nil, err
	}
	shard, err := archivewiring.PinShardOf(conf)
	if err != nil {
		return nil, err
	}
	history, err := archivewiring.NewPinHistory(genesis, rp.Protocol, shard, archivewiring.PinLimits{})
	if err != nil {
		return nil, err
	}
	for epoch := uint64(2); epoch <= rp.RootEpoch; epoch++ {
		b, err := read(epoch)
		if err != nil {
			return nil, err
		}
		bundle, _, err := q3active.DecodeBundle(b)
		if err != nil {
			return nil, fmt.Errorf("activation bundle %d: %w", epoch-1, err)
		}
		if err := history.Activate(ctx, bundle); err != nil {
			return nil, fmt.Errorf("activation bundle %d: %w", epoch-1, err)
		}
	}
	return baseAdmissionFile(ctx, history, evidence, rp, uc, executionGenesis)
}

// executionGenesis is the hash of block 0, from the finalized genesis validated as the shard node validates it.
func (f *baseAdmissionFlags) executionGenesis(genesis *types.RootTrustBaseV1, conf *types.PartitionDescriptionRecord) ([32]byte, error) {
	if f.b1Profile == "" {
		origin, _, err := loadGenesisOriginLayout(conf, f.genesis, "", genesis.GetEpoch(), f.layout)
		return [32]byte(origin.BlockHash()), err
	}
	profile, history, err := loadB1Deployment(f.b1Profile, genesis, conf)
	if err != nil {
		return [32]byte{}, err
	}
	origin, _, err := loadB1GenesisOrigin(conf, profile, history, f.genesis, "")
	return [32]byte(origin.BlockHash()), err
}

func baseAdmissionFile(ctx context.Context, history *archivewiring.PinHistory, evidence archive.BaseEvidence, rp *seed.RestorePin, uc *types.UnicityCertificate,
	executionGenesis [32]byte) ([]byte, error) {
	if len(uc.InputRecord.BlockHash) != 32 || uc.GetRootEpoch() != rp.RootEpoch {
		return nil, errors.New("the pin certifies no block")
	}
	hash := [32]byte(uc.InputRecord.BlockHash)
	block, err := archivewiring.EvidenceBlock(evidence, hash)
	if err != nil {
		return nil, err
	}
	admission, err := history.BaseAdmission(ctx, hash, block, executionGenesis, archivewiring.NewRootIntervals(history.Verified()).Ordinary)
	if err != nil {
		return nil, fmt.Errorf("--base-evidence: %w", err)
	}
	out, err := json.Marshal(admission)
	return append(out, '\n'), err
}
