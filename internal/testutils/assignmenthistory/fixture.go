package assignmenthistory

import (
	"bytes"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/epoch/trust"
	assignment "github.com/unicitynetwork/bft-core/core/handoff/assignment"
	"github.com/unicitynetwork/bft-core/core/rootchain/partitions"
	"github.com/unicitynetwork/bft-core/internal/testutils/identityfix"
	"github.com/unicitynetwork/bft-core/internal/testutils/logger"
	abcrypto "github.com/unicitynetwork/bft-go-base/crypto"
	"github.com/unicitynetwork/bft-go-base/types"
)

type Fixture struct {
	path       string
	Genesis    *types.PartitionDescriptionRecord
	Identities []assignment.Identity
}

func evmConf(t *testing.T, epoch, start uint64, params map[string]string, nodes ...string) *types.PartitionDescriptionRecord {
	t.Helper()
	var vs []*types.NodeInfo
	for _, n := range nodes {
		signer, err := abcrypto.NewInMemorySecp256K1Signer()
		require.NoError(t, err)
		verifier, err := signer.Verifier()
		require.NoError(t, err)
		key, err := verifier.MarshalPublicKey()
		require.NoError(t, err)
		vs = append(vs, &types.NodeInfo{NodeID: n, SigKey: key, Stake: 1})
	}
	return &types.PartitionDescriptionRecord{Version: 1, NetworkID: 5, PartitionID: 8, PartitionTypeID: 8, TypeIDLen: 8, UnitIDLen: 256,
		T2Timeout: 5 * time.Second, Epoch: epoch, EpochStart: start, PartitionParams: params, Validators: vs}
}

func New(t *testing.T) *Fixture {
	t.Helper()
	h := &Fixture{path: filepath.Join(t.TempDir(), "orchestration.db")}
	params := map[string]string{"seal_registry_genesis": "g"}
	h.Genesis = evmConf(t, 0, 1, params, "ev-a", "ev-b")
	root := []trust.RootMember{{NodeID: "r-a", Key: bytes.Repeat([]byte{1}, 33), Weight: 1}, {NodeID: "r-b", Key: bytes.Repeat([]byte{2}, 33), Weight: 1}}
	h.Identities = identityfix.Identities(root, h.Genesis, []trust.Binding{{RootNodeID: "r-a", EVMNodeID: "ev-a"}, {RootNodeID: "r-b", EVMNodeID: "ev-b"}})
	return h
}

func (h *Fixture) Open(t *testing.T) *partitions.Orchestration {
	t.Helper()
	o, err := partitions.NewOrchestration(5, h.path, logger.New(t), partitions.WithNoSync())
	require.NoError(t, err)
	return o
}

// install commits a step of the given kind with a successor derived from the last installed configuration.
func (h *Fixture) Install(t *testing.T, o *partitions.Orchestration, last *types.PartitionDescriptionRecord, kind uint64, epoch, start uint64) *types.PartitionDescriptionRecord {
	t.Helper()
	succ, err := trust.NewSuccessor(last, []*types.NodeInfo{last.Validators[0], last.Validators[1]})
	require.NoError(t, err)
	raw, err := types.Cbor.Marshal(succ)
	require.NoError(t, err)
	c := identityfix.Shaped(assignment.Candidate{Version: assignment.CandidateVersion, Predecessor: bytes.Repeat([]byte{byte(epoch)}, 32), Assignment: raw})
	if kind == assignment.KindRecovery {
		c.Kind, c.PoPs, c.ReplacedAssignment = assignment.KindRecovery, nil, bytes.Repeat([]byte{4}, 32)
	}
	prov, err := identityfix.ProvenanceFor(c, byte(epoch), epoch+1)
	require.NoError(t, err)
	pb, err := prov.Bytes()
	require.NoError(t, err)
	activated, err := trust.Activate(succ, start)
	require.NoError(t, err)
	require.NoError(t, o.InstallDerivedShardConfig(activated, pb))
	return activated
}
