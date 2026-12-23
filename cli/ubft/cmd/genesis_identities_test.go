package cmd

import (
	"bytes"
	"crypto"
	"encoding/binary"
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	epochtrust "github.com/unicitynetwork/bft-core/core/epoch/trust"
	assignment "github.com/unicitynetwork/bft-core/core/handoff/assignment"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/core/rootchain/partitions"
	"github.com/unicitynetwork/bft-core/core/rootchain/testutils"
	"github.com/unicitynetwork/bft-core/internal/testutils/logger"
	"github.com/unicitynetwork/bft-go-base/types"
)

const genesisNetwork = types.NetworkID(5)

// genesisDeployment is a four-entity PoA genesis: the root trust base, the coupled EVM shard's genesis configuration and the bindings.
type genesisDeployment struct {
	tb       *types.RootTrustBaseV1
	conf     *types.PartitionDescriptionRecord
	bindings []epochtrust.Binding
}

func newGenesisDeployment(t *testing.T) genesisDeployment {
	t.Helper()
	_, roots := testutils.CreateTestNodes(t, 4)
	_, evms := testutils.CreateTestNodes(t, 4)
	for i := range roots {
		roots[i].Stake, evms[i].Stake = 1, 1
	}
	d := genesisDeployment{
		tb: &types.RootTrustBaseV1{NetworkID: genesisNetwork, Epoch: 1, RootNodes: roots, QuorumThreshold: 3},
		conf: &types.PartitionDescriptionRecord{Version: 1, NetworkID: genesisNetwork, PartitionID: 8, ShardID: types.ShardID{}, PartitionTypeID: 8,
			TypeIDLen: 8, UnitIDLen: 256, T2Timeout: 2500 * time.Millisecond, Validators: evms, Epoch: 0, EpochStart: 1,
			PartitionParams: map[string]string{epochtrust.CouplingParam: "true",
				// the DEV continuity budget (D <= 1/4) does not allow any reweighting of a four-member committee; a weighted rotation commits its own
				storage.ParamContinuityMaxDist: "1/1"}},
	}
	for i := range roots {
		d.bindings = append(d.bindings, epochtrust.Binding{RootNodeID: roots[i].NodeID, EVMNodeID: evms[i].NodeID})
	}
	return d
}

func (d genesisDeployment) orchestration(t *testing.T) *partitions.Orchestration {
	t.Helper()
	o, err := partitions.NewOrchestration(genesisNetwork, filepath.Join(t.TempDir(), "orchestration.db"), logger.New(t))
	require.NoError(t, err)
	t.Cleanup(func() { _ = o.Close() })
	o.EnableHandoffProfile()
	require.NoError(t, o.InitGenesisShardConfigs(d.conf))
	return o
}

func (d genesisDeployment) file(t *testing.T, ids []assignment.Identity) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "genesis-identities.json")
	require.NoError(t, writeJSONFile(path, ids))
	return path
}

func TestThePoAGenesisIdentitiesAreDerivedFromTheCommitteeAndAreValid(t *testing.T) {
	d := newGenesisDeployment(t)
	ids, err := poaGenesisIdentities(d.tb, d.conf, d.bindings)
	require.NoError(t, err)
	require.Len(t, ids, 4)
	for _, i := range ids {
		require.Len(t, i.StakingID, assignment.StakingIDLen)
		require.Len(t, i.OperatorPayee, assignment.PayeeLen)
		require.EqualValues(t, 1, i.Generation)
		require.EqualValues(t, 1, i.Weight)
	}
	again, err := poaGenesisIdentities(d.tb, d.conf, d.bindings)
	require.NoError(t, err)
	require.Equal(t, ids, again, "reproducible from the genesis alone")

	// a weight change moves the record's weight only: the staking id, payee and exposure stay the entity's own
	d.tb.RootNodes[0].Stake, d.conf.Validators[0].Stake = 6, 6
	heavy, err := poaGenesisIdentities(d.tb, d.conf, d.bindings)
	require.NoError(t, err)
	byRoot := func(ids []assignment.Identity, id string) assignment.Identity {
		for _, i := range ids {
			if i.RootNodeID == id {
				return i
			}
		}
		t.Fatalf("no record for %s", id)
		return assignment.Identity{}
	}
	before, after := byRoot(ids, d.tb.RootNodes[0].NodeID), byRoot(heavy, d.tb.RootNodes[0].NodeID)
	require.EqualValues(t, 6, after.Weight)
	before.Weight, before.RawWeight = after.Weight, after.RawWeight
	require.Equal(t, before, after)

	for name, tc := range map[string]struct {
		mutate func(*genesisDeployment)
		cause  error
	}{
		"a binding to a node that is not in the genesis": {func(d *genesisDeployment) { d.bindings[0].EVMNodeID = "nobody" }, ErrGenesisIdentities},
		"an EVM validator that is not bound":             {func(d *genesisDeployment) { d.bindings = d.bindings[:3] }, epochtrust.ErrCoupling},
		"unequal weights across a pair":                  {func(d *genesisDeployment) { d.conf.Validators[1].Stake = 2 }, epochtrust.ErrCoupling},
	} {
		bad := newGenesisDeployment(t)
		tc.mutate(&bad)
		_, err := poaGenesisIdentities(bad.tb, bad.conf, bad.bindings)
		require.ErrorIs(t, err, ErrGenesisIdentities, name)
		require.ErrorIs(t, err, tc.cause, name)
	}
}

func TestTheGenesisBaselineIsRecordedOnceAndServedAsTheAcknowledgedCommittee(t *testing.T) {
	d := newGenesisDeployment(t)
	o := d.orchestration(t)
	ids, err := poaGenesisIdentities(d.tb, d.conf, d.bindings)
	require.NoError(t, err)
	path := d.file(t, ids)

	_, _, err = o.AcknowledgedIdentities(8, types.ShardID{}, 0)
	require.ErrorIs(t, err, partitions.ErrNoBaseline, "nothing records the baseline before the file is consumed")

	require.NoError(t, seedGenesisIdentities(o, d.tb, []*types.PartitionDescriptionRecord{d.conf}, path))
	got, hash, err := o.AcknowledgedIdentities(8, types.ShardID{}, 0)
	require.NoError(t, err)
	require.Equal(t, ids, got)
	digest, err := assignment.IdentitiesDigest(ids)
	require.NoError(t, err)
	want, err := assignment.AssignmentHash(d.conf, digest)
	require.NoError(t, err)
	require.Equal(t, want, hash)

	require.NoError(t, seedGenesisIdentities(o, d.tb, []*types.PartitionDescriptionRecord{d.conf}, path), "a restart records the same set again")

	// a different committee is a conflict, never an overwrite: another payee for one entity, otherwise valid
	other := append([]assignment.Identity(nil), ids...)
	other[0].OperatorPayee = bytes.Repeat([]byte{0x7e}, assignment.PayeeLen)
	err = seedGenesisIdentities(o, d.tb, []*types.PartitionDescriptionRecord{d.conf}, d.file(t, other))
	require.ErrorIs(t, err, ErrGenesisIdentitiesConflict)
	require.ErrorIs(t, err, partitions.ErrDerivedConflict)
	got, _, err = o.AcknowledgedIdentities(8, types.ShardID{}, 0)
	require.NoError(t, err)
	require.Equal(t, ids, got, "the recorded baseline is unchanged")
}

// Each refusal differs from the control in one thing; nothing is recorded.
func TestTheGenesisIdentitiesFileIsRefusedWhenItIsNotThisGenesis(t *testing.T) {
	control := newGenesisDeployment(t)
	ids, err := poaGenesisIdentities(control.tb, control.conf, control.bindings)
	require.NoError(t, err)

	refused := func(name string, cause error, records func([]assignment.Identity) []assignment.Identity, confs func(*genesisDeployment) []*types.PartitionDescriptionRecord) {
		t.Helper()
		d := newGenesisDeployment(t)
		d.tb, d.conf, d.bindings = control.tb, control.conf, control.bindings
		o := d.orchestration(t)
		list := []*types.PartitionDescriptionRecord{d.conf}
		if confs != nil {
			list = confs(&d)
		}
		err := seedGenesisIdentities(o, d.tb, list, d.file(t, records(append([]assignment.Identity(nil), ids...))))
		require.ErrorIs(t, err, ErrGenesisIdentities, name)
		require.ErrorIs(t, err, cause, name)
		_, _, err = o.AcknowledgedIdentities(8, types.ShardID{}, 0)
		require.ErrorIs(t, err, partitions.ErrNoBaseline, "%s: nothing is recorded", name)
	}
	same := func(ids []assignment.Identity) []assignment.Identity { return ids }
	require.NoError(t, seedGenesisIdentities(control.orchestration(t), control.tb, []*types.PartitionDescriptionRecord{control.conf}, control.file(t, same(ids))), "control")

	refused("a root key that is not the trust base's", assignment.ErrIdentity, func(ids []assignment.Identity) []assignment.Identity {
		ids[0].RootKey = bytes.Repeat([]byte{0x02}, epochtrust.KeyLen)
		return ids
	}, nil)
	refused("an EVM key that is not the validator's", assignment.ErrIdentity, func(ids []assignment.Identity) []assignment.Identity {
		ids[1].EVMKey = bytes.Repeat([]byte{0x03}, epochtrust.KeyLen)
		return ids
	}, nil)
	refused("a weight that is not the member's", assignment.ErrIdentity, func(ids []assignment.Identity) []assignment.Identity {
		ids[2].Weight = 5
		return ids
	}, nil)
	refused("a record for a root node that is not in the genesis", epochtrust.ErrCoupling, func(ids []assignment.Identity) []assignment.Identity {
		ids[3].RootNodeID = "stranger"
		return ids
	}, nil)
	refused("a committee record missing", epochtrust.ErrCoupling, func(ids []assignment.Identity) []assignment.Identity { return ids[:3] }, nil)
	refused("no coupled genesis shard", ErrGenesisIdentities, same, func(d *genesisDeployment) []*types.PartitionDescriptionRecord {
		plain := *d.conf
		plain.PartitionParams = map[string]string{}
		return []*types.PartitionDescriptionRecord{&plain}
	})
	refused("two coupled genesis shards", ErrGenesisIdentities, same, func(d *genesisDeployment) []*types.PartitionDescriptionRecord {
		second := *d.conf
		second.PartitionID = 9
		return []*types.PartitionDescriptionRecord{d.conf, &second}
	})
}

// The first coupled handoff: the authorization derived from the context and the genesis committee is admitted by the root's own lifecycle
// check against the baseline the root recorded, and each way K can differ from that baseline is refused with its own sentinel.
func TestTheFirstCoupledHandoffAuthorizationIsAdmittedAgainstTheRecordedBaseline(t *testing.T) {
	d := newGenesisDeployment(t)
	o := d.orchestration(t)
	ids, err := poaGenesisIdentities(d.tb, d.conf, d.bindings)
	require.NoError(t, err)
	require.NoError(t, seedGenesisIdentities(o, d.tb, []*types.PartitionDescriptionRecord{d.conf}, d.file(t, ids)))

	predecessor := bytes.Repeat([]byte{0xb0}, 32)
	ectx := consensus.EVMAssignmentContext{Network: uint64(genesisNetwork), Predecessor: predecessor, Attempt: 0, Installed: d.conf, Acknowledged: d.conf}
	a, err := poaAuthorization(ectx, 31337, ids)
	require.NoError(t, err)

	lifecycle, err := storage.LifecycleFor(o, 8, types.ShardID{}, 0, d.conf)
	require.NoError(t, err)
	// the successor committee: the same entities and keys, one reweighted within the continuity budget the genesis configuration commits
	successor := append([]assignment.Identity(nil), ids...)
	successor[0].Weight = 2
	candidate := func(a *assignment.Authorization, base []byte) assignment.Candidate {
		return assignment.Candidate{Version: assignment.CandidateVersion, Kind: assignment.KindPrimary, Network: uint64(genesisNetwork), Predecessor: base,
			Identities: successor, Authorization: a}
	}
	require.NoError(t, assignment.VerifyLifecycle(candidate(a, predecessor), lifecycle), "the control is admitted")

	// K is not the recorded committee: one entity's payee differs
	otherK := append([]assignment.Identity(nil), ids...)
	otherK[0].OperatorPayee = bytes.Repeat([]byte{0x7e}, assignment.PayeeLen)
	wrongK, err := poaAuthorization(ectx, 31337, otherK)
	require.NoError(t, err)
	require.ErrorIs(t, assignment.VerifyLifecycle(candidate(wrongK, predecessor), lifecycle), assignment.ErrNotIncumbent)

	// the authorization is based on another assignment: the context's acknowledged configuration is not the recorded one
	otherConf := *d.conf
	otherConf.T2Timeout = 3 * time.Second
	wrongBase, err := poaAuthorization(consensus.EVMAssignmentContext{Network: uint64(genesisNetwork), Predecessor: predecessor, Acknowledged: &otherConf}, 31337, ids)
	require.NoError(t, err)
	require.ErrorIs(t, assignment.VerifyLifecycle(candidate(wrongBase, predecessor), lifecycle), assignment.ErrNotIncumbent)

	// the candidate's predecessor is not the root body the authorization is based on
	require.ErrorIs(t, assignment.VerifyLifecycle(candidate(a, bytes.Repeat([]byte{0xc1}, 32)), lifecycle), assignment.ErrAuthorization)

	// an incomplete context yields no authorization
	_, err = poaAuthorization(consensus.EVMAssignmentContext{Network: uint64(genesisNetwork)}, 31337, ids)
	require.ErrorIs(t, err, ErrGenesisIdentities)
}

// A supersession is authorized while an activated assignment waits for its acknowledgement: the context then reports the pending configuration as
// installed, and K and the base are still the LAST ACKNOWLEDGED assignment (the verifier takes nothing else). The authorization is the same with
// or without a pending assignment, and one based on the pending configuration is refused as not based on the incumbent.
func TestTheAuthorizationOfASupersessionIsBasedOnTheAcknowledgedAssignment(t *testing.T) {
	d := newGenesisDeployment(t)
	o := d.orchestration(t)
	ids, err := poaGenesisIdentities(d.tb, d.conf, d.bindings)
	require.NoError(t, err)
	require.NoError(t, seedGenesisIdentities(o, d.tb, []*types.PartitionDescriptionRecord{d.conf}, d.file(t, ids)))
	predecessor := bytes.Repeat([]byte{0xb0}, 32)
	lifecycle, err := storage.LifecycleFor(o, 8, types.ShardID{}, 0, d.conf)
	require.NoError(t, err)
	successor := append([]assignment.Identity(nil), ids...)
	successor[0].Weight = 2
	candidate := func(a *assignment.Authorization) assignment.Candidate {
		return assignment.Candidate{Version: assignment.CandidateVersion, Kind: assignment.KindPrimary, Network: uint64(genesisNetwork), Predecessor: predecessor,
			Identities: successor, Authorization: a}
	}

	// the pending assignment: a later epoch with another configuration, activated and not acknowledged
	pending := *d.conf
	pending.Epoch = d.conf.Epoch + 1
	pending.T2Timeout = 3 * time.Second
	steady := consensus.EVMAssignmentContext{Network: uint64(genesisNetwork), Predecessor: predecessor, Installed: d.conf, Acknowledged: d.conf}
	waiting := consensus.EVMAssignmentContext{Network: uint64(genesisNetwork), Predecessor: predecessor, Installed: &pending, Acknowledged: d.conf, Pending: true}

	fromSteady, err := poaAuthorization(steady, 31337, ids)
	require.NoError(t, err)
	fromWaiting, err := poaAuthorization(waiting, 31337, ids)
	require.NoError(t, err)
	require.Equal(t, fromSteady.BaseAssignmentHash, fromWaiting.BaseAssignmentHash, "one rule: the base is the acknowledged assignment, pending or not")
	require.NoError(t, assignment.VerifyLifecycle(candidate(fromWaiting), lifecycle), "the authorization derived while an assignment is pending is admitted")

	// the base taken from the pending configuration (the old rule) is the wrong assignment
	basedOnPending, err := poaAuthorization(consensus.EVMAssignmentContext{Network: uint64(genesisNetwork), Predecessor: predecessor, Installed: &pending, Acknowledged: &pending}, 31337, ids)
	require.NoError(t, err)
	require.NotEqual(t, fromWaiting.BaseAssignmentHash, basedOnPending.BaseAssignmentHash)
	require.ErrorIs(t, assignment.VerifyLifecycle(candidate(basedOnPending), lifecycle), assignment.ErrNotIncumbent)

	// a context without the acknowledged configuration yields no authorization (the installed one is never a substitute)
	_, err = poaAuthorization(consensus.EVMAssignmentContext{Network: uint64(genesisNetwork), Predecessor: predecessor, Installed: d.conf}, 31337, ids)
	require.ErrorIs(t, err, ErrGenesisIdentities)
}

func TestTheGenesisIdentitiesAndAuthorizationCommandsWriteTheFilesTheRootConsumes(t *testing.T) {
	d := newGenesisDeployment(t)
	dir := t.TempDir()
	tbFile, confFile, bindFile := filepath.Join(dir, "trust-base.json"), filepath.Join(dir, "shard-conf.json"), filepath.Join(dir, "bindings.json")
	require.NoError(t, writeJSONFile(tbFile, d.tb))
	require.NoError(t, writeJSONFile(confFile, d.conf))
	require.NoError(t, writeJSONFile(bindFile, d.bindings))
	idsFile := filepath.Join(dir, "ids.json")

	_, err := runCLI(t, "genesis-identities", "generate", "--trust-base", tbFile, "--shard-conf", confFile, "--bindings", bindFile, "--out", idsFile)
	require.NoError(t, err)
	ids, _, err := readIdentities(idsFile)
	require.NoError(t, err)
	want, err := poaGenesisIdentities(d.tb, d.conf, d.bindings)
	require.NoError(t, err)
	require.Equal(t, want, ids)
	o := d.orchestration(t)
	require.NoError(t, seedGenesisIdentities(o, d.tb, []*types.PartitionDescriptionRecord{d.conf}, idsFile))
	require.NoError(t, seedGenesisIdentities(o, d.tb, nil, ""), "restart with persisted identities")
	records, _, err := o.AcknowledgedIdentities(d.conf.PartitionID, d.conf.ShardID, 0)
	require.NoError(t, err)
	var last uint64
	for _, id := range records {
		require.Len(t, id.StakingID, 32)
		require.Equal(t, make([]byte, 24), id.StakingID[:24])
		n := binary.BigEndian.Uint64(id.StakingID[24:])
		require.Greater(t, n, last)
		last = n
	}
	state, err := storage.NewShardInfo(d.conf, crypto.SHA256, records)
	require.NoError(t, err)
	require.EqualValues(t, 1, state.TR.Round)
	require.NotEmpty(t, state.TR.Leader)

	ctxFile, authFile := filepath.Join(dir, "context.json"), filepath.Join(dir, "authorization.json")
	require.NoError(t, writeJSONFile(ctxFile, consensus.EVMAssignmentContext{Network: uint64(genesisNetwork), Predecessor: bytes.Repeat([]byte{0xb0}, 32), Installed: d.conf, Acknowledged: d.conf}))
	_, err = runCLI(t, "root", "handoff", "evm-authorization", "--context", ctxFile, "--incumbent", idsFile, "--chain", "31337", "--out", authFile)
	require.NoError(t, err)
	a, err := readAuthorization(authFile)
	require.NoError(t, err)
	_, err = a.Digest()
	require.NoError(t, err)
	require.EqualValues(t, 31337, a.Chain)
	require.Equal(t, ids, a.K)

	// a binding that names a node outside the genesis: no file
	bad := append([]epochtrust.Binding(nil), d.bindings...)
	bad[0].RootNodeID = "stranger"
	require.NoError(t, writeJSONFile(bindFile, bad))
	_, err = runCLI(t, "genesis-identities", "generate", "--trust-base", tbFile, "--shard-conf", confFile, "--bindings", bindFile, "--out", filepath.Join(dir, "no.json"))
	require.ErrorIs(t, err, ErrGenesisIdentities)
	require.NoFileExists(t, filepath.Join(dir, "no.json"))
}

// The root records the provisioned baseline after the genesis shard configurations are loaded and before it serves anything: a helper test
// cannot see the call being dropped or moved.
func TestRootNodeRunRecordsTheGenesisIdentitiesAfterTheShardConfigurations(t *testing.T) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "root_node.go", nil, 0)
	require.NoError(t, err)
	first := map[string]token.Pos{}
	ast.Inspect(file, func(n ast.Node) bool {
		if call, ok := n.(*ast.CallExpr); ok {
			if id, ok := call.Fun.(*ast.Ident); ok {
				if _, seen := first[id.Name]; !seen {
					first[id.Name] = call.Pos()
				}
			}
		}
		return true
	})
	for _, name := range []string{"loadShardConfs", "seedGenesisIdentities"} {
		require.Contains(t, first, name)
	}
	require.Less(t, first["loadShardConfs"], first["seedGenesisIdentities"])
}

func TestEVMGenesisRejectsMissingOrMalformedIDsAtStartup(t *testing.T) {
	d := newGenesisDeployment(t)
	o := d.orchestration(t)
	require.ErrorContains(t, seedGenesisIdentities(o, d.tb, nil, ""), "--genesis-identities")
	ids, err := poaGenesisIdentities(d.tb, d.conf, d.bindings)
	require.NoError(t, err)
	ids[0].StakingID[0] = 1
	err = seedGenesisIdentities(o, d.tb, []*types.PartitionDescriptionRecord{d.conf}, d.file(t, ids))
	require.ErrorContains(t, err, "staking ID")
	_, _, err = o.AcknowledgedIdentities(d.conf.PartitionID, d.conf.ShardID, 0)
	require.ErrorIs(t, err, partitions.ErrNoBaseline)
	delete(d.conf.PartitionParams, epochtrust.CouplingParam)
	for _, encoded := range []string{"", "1:2:3", "1:2:3:3", "1:2:3:0", "1:2:3:-1", "1:2:3:04", "1:2:3:18446744073709551616"} {
		d.conf.PartitionParams[storage.EVMStakingIDsParam] = encoded
		err := loadShardConfs(o, false, []*types.PartitionDescriptionRecord{d.conf})
		require.ErrorContains(t, err, storage.EVMStakingIDsParam, encoded)
		require.NotContains(t, err.Error(), "\n")
	}
}

func TestIndependentEVMGenesisFromShardCommand(t *testing.T) {
	d := newGenesisDeployment(t)
	dir := t.TempDir()
	args := []string{"shard-conf", "generate", "--home", dir, "--network-id", "5", "--partition-id", "9", "--partition-type-id", "8", "--epoch-start", "1", "--t2-timeout", "5000"}
	for _, v := range d.conf.Validators {
		file := filepath.Join(dir, v.NodeID+".json")
		require.NoError(t, writeJSONFile(file, v))
		args = append(args, "--node-info", file)
	}
	_, err := runCLI(t, args...)
	require.NoError(t, err)
	conf, err := readShardConf(filepath.Join(dir, "shard-conf-9_0.json"))
	require.NoError(t, err)
	require.False(t, epochtrust.CouplingRequired(conf))
	require.NotEmpty(t, conf.PartitionParams[storage.EVMStakingIDsParam])
	// The quickstart registers the independent shard over HTTP. Exercise
	// both admission and the real first extension with no handoff profile.
	o, err := partitions.NewOrchestration(genesisNetwork, filepath.Join(dir, "orchestration.db"), logger.New(t))
	require.NoError(t, err)
	t.Cleanup(func() { _ = o.Close() })
	put := func() int {
		data, err := json.Marshal(conf)
		require.NoError(t, err)
		rec := httptest.NewRecorder()
		configurationsHandler(false, o.AddShardConfig)(rec, httptest.NewRequest(http.MethodPut, "/api/v1/configurations", bytes.NewReader(data)))
		return rec.Code
	}
	encoded := conf.PartitionParams[storage.EVMStakingIDsParam]
	delete(conf.PartitionParams, storage.EVMStakingIDsParam)
	require.Equal(t, http.StatusBadRequest, put())
	conf.PartitionParams[storage.EVMStakingIDsParam] = encoded
	require.Equal(t, http.StatusOK, put())
	require.NoError(t, seedGenesisIdentities(o, d.tb, nil, ""))
	_, _, err = o.AcknowledgedIdentities(conf.PartitionID, conf.ShardID, 0)
	require.ErrorIs(t, err, partitions.ErrNoBaseline, "independent seats must not create a handoff baseline")
	genesis, err := storage.NewGenesisBlock(genesisNetwork, crypto.SHA256, storage.GenesisPins{})
	require.NoError(t, err)
	child, err := genesis.Extend(&rctypes.BlockData{Version: rctypes.VersionLegacy, Round: 2, Epoch: 1, Timestamp: genesis.BlockData.Timestamp + 1, Payload: &rctypes.Payload{}}, nil, o, crypto.SHA256, slog.New(slog.DiscardHandler))
	require.NoError(t, err)
	state := child.ShardState.States[types.PartitionShardID{PartitionID: conf.PartitionID, ShardID: conf.ShardID.Key()}]
	require.NotNil(t, state)
	require.EqualValues(t, 1, state.AssignmentStart)
	require.NotEmpty(t, state.TR.Leader)
}
