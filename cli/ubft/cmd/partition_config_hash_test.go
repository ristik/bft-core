package cmd

import (
	"encoding/hex"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	epochtrust "github.com/unicitynetwork/bft-core/core/epoch/trust"
	"github.com/unicitynetwork/bft-go-base/util"
)

func TestPartitionConfigurationHashes(t *testing.T) {
	dir := t.TempDir()
	fixture, err := readShardConf("testdata/vr-genesis/full-shard-conf.json")
	require.NoError(t, err)
	node := filepath.Join(dir, "node.json")
	require.NoError(t, util.WriteJsonFile(node, fixture.Validators[0]))
	flags := &ShardConfGenerateFlags{
		baseFlags: &baseFlags{HomeDir: dir},
		NetworkID: 5, PartitionID: 9, PartitionTypeID: 9, ShardID: "0x80",
		EpochStart: 1, T2Timeout: 2500, NodeInfoFiles: []string{node},
	}
	require.NoError(t, shardConfGenerate(flags))
	// SHA-256 of the original PDRs at 661f14257.
	for path, want := range map[string]string{
		filepath.Join(dir, "shard-conf-9_0.json"):                              "6866b25f4657c4dee71059dc18b8c264ef72c5649a77724fa109c5a13265b61a",
		"testdata/vr-genesis/full-shard-conf.json":                             "c13671d13c94c398f27094b7f92e72b840b10222d29f43ff0cd886b4f1a32878",
		"testdata/vr-genesis-dev/full-shard-conf.json":                         "afccdb3b3505bcad7d3904e406c52743216b21e3fd08ee8674584de15515e5ba",
		"testdata/vr-genesis-legacy/full-shard-conf.json":                      "78bcd9c07118e75f8fa9ce43625bce2afb1d73a1636c18031e6e830bcf9b7a43",
		"../../../xrepo/testdata/genesis/shard-conf-full.json":                 "b5d31545e7c717ce5a2f206ac5276522a6fad5691b2dfd08c3610a2420d94a4a",
		"../../../deploy/testnet/faucet/evidence/before-reset/shard-conf.json": "ef0b81162e5371a1c032dddced1040ba0743310e1c8a28da4a92b0c0359571e5",
		"../../../deploy/testnet/faucet/evidence/after-reset/shard-conf.json":  "914bd3a6df755615719cd5ea0257c544436b1ce6b6cafa067c01e484d436448b",
	} {
		p, err := readShardConf(path)
		require.NoError(t, err)
		h, err := epochtrust.PDRHash(p)
		require.NoError(t, err)
		require.Equal(t, want, hex.EncodeToString(h[:]), path)
	}
}
