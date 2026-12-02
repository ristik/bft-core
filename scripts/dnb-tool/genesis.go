package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/unicitynetwork/bft-core/core/epoch/format"
	"github.com/unicitynetwork/bft-core/evm/registry/genesis"
	"github.com/unicitynetwork/bft-go-base/types"
)

// executionGenesis validates the finalized execution genesis a generation's clients start from as the B1 origin of its full shard configuration,
// root trust base and B1 profile (registrygenesis.B1Origin, the shard node's own check), and prints the block-0 hash it derives. The bridge
// deployer compares that hash with the manifest's and the running chain's before it trusts what it reads from the file (bft-core#1355).
func executionGenesis(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("execution-genesis", flag.ContinueOnError)
	genesis := fs.String("genesis", "", "the finalized genesis.json the execution clients run")
	shard := fs.String("full-shard-conf", "", "the full EVM shard configuration")
	profile := fs.String("b1-profile", "", "the B1 profile")
	trust := fs.String("trust-base", "", "the root trust base")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *genesis == "" || *shard == "" || *profile == "" || *trust == "" {
		return fmt.Errorf("--genesis, --full-shard-conf, --b1-profile and --trust-base are required")
	}
	finalized, err := os.ReadFile(*genesis)
	if err != nil {
		return err
	}
	var conf types.PartitionDescriptionRecord
	if err := readJSON(*shard, &conf); err != nil {
		return err
	}
	var tb types.RootTrustBaseV1
	if err := readJSON(*trust, &tb); err != nil {
		return err
	}
	p, err := registrygenesis.ReadB1ProfileFile(*profile)
	if err != nil {
		return err
	}
	h, err := q3format.NewHistory(&tb)
	if err != nil {
		return err
	}
	origin, err := registrygenesis.B1Origin(&conf, p, h, finalized, nil, registrygenesis.DefaultGenesisJSONLimits())
	if err != nil {
		return fmt.Errorf("the genesis does not validate as the B1 origin of its shard configuration: %w", err)
	}
	_, err = fmt.Fprintln(out, origin.BlockHash().Hex())
	return err
}

func readJSON(path string, v any) error {
	b, err := os.ReadFile(path) // #nosec G304 -- operator-supplied path
	if err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}
