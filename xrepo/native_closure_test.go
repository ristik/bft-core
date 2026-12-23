package xrepo

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	vrword "github.com/unicitynetwork/bft-core/core/encoding/word"
	q3format "github.com/unicitynetwork/bft-core/core/epoch/format"
	rootregistry "github.com/unicitynetwork/bft-core/core/epoch/rules/registry"
	epochtrust "github.com/unicitynetwork/bft-core/core/epoch/trust"
	handoffassign "github.com/unicitynetwork/bft-core/core/handoff/assignment"
	handoffdelivery "github.com/unicitynetwork/bft-core/core/handoff/delivery"
	handoffstate "github.com/unicitynetwork/bft-core/core/handoff/state"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/votesig"
	"github.com/unicitynetwork/bft-core/core/rootchain/partitions"
	"github.com/unicitynetwork/bft-core/core/rootrecords"
	possign "github.com/unicitynetwork/bft-core/core/signingauthority/possession"
	evmassign "github.com/unicitynetwork/bft-core/evm/assignment"
	posclosure "github.com/unicitynetwork/bft-core/evm/pos/closure"
	poshistory "github.com/unicitynetwork/bft-core/evm/pos/history"
	vradmit "github.com/unicitynetwork/bft-core/evm/registry/admit"
	vrhandoff "github.com/unicitynetwork/bft-core/evm/registry/handoff"
	vrschema "github.com/unicitynetwork/bft-core/evm/registry/schema"
	"github.com/unicitynetwork/bft-core/internal/testutils/logger"
	"github.com/unicitynetwork/bft-core/internal/testutils/q3fixture"
	"github.com/unicitynetwork/bft-core/internal/testutils/vrhandofffix"
	"github.com/unicitynetwork/bft-core/internal/testutils/xreponative"
	"github.com/unicitynetwork/bft-go-base/types"
)

// The native-handoff closure vector: a validator-registry native repair output, published after a removal that changes the retained
// identities' quantized weights, together with the root records custody must apply for it: the Closure of the genesis assignment, the
// Ack and Boundary that install the elected primary, the Closure of the primary, the Ack and Boundary that install the native assignment
// and the later Closure of the native assignment.
//
// The vector is produced by production code only. The candidates are the validator registry's own outputs, projected by
// evm/registry/handoff.UnsignedCandidate (the registry's admission rules, the successor derivation and the authorization folded in), and
// the root installs exactly those retained candidates. The ids and both closure digests come from a real Orchestration store
// (poshistory.OrchestrationHistory) and from the ClosureProposer over real, verified V3 witnesses. The acknowledgements are projected by
// the production VR projection: posStep.ackVR decodes the retained candidate of the body the commit named, requires its result to be
// the staged one and appends rootrecords.AckBoundary's pair, which is exactly what this test does (ackVR itself is a method of a
// storage-internal step type exported only to that package's tests, and core may not import evm — scripts/ci/check-core-imports — so
// the two worlds can only meet outside core). The file therefore carries the Ack + Boundary pair every VR generation emits.
//
// The deployment words are the contracts fixture's (test/p85/XRepoNativeClosure.t.sol): its network is keccak("p85-test-network"), its
// EVM chain id is forge's default 31337, and the mock validator registry the test etches at nativeRegistryAddress is custody's
// deployment domain, the address the exposure and native-assignment formulas name.
const nativeClosurePath = "testdata/go-native-closure.json"

const (
	xrepoNativeNetworkText   = "p85-test-network"
	xrepoNativeChainID       = 31337
	xrepoNativeRootNetwork   = 5
	xrepoNativeAttempt       = 7
	xrepoNativeNextAttempt   = 8
	xrepoNativeGenesisRounds = 1
	// xrepoNativeRawWeight is the raw bonded weight of every identity. The genesis and the elected primary have five seats of 16,000, a
	// total of 80,000 above the quantization cap B = 65,536, so the primary commits q = 8,000 each; the native output after a removal keeps
	// four of them, a total of 64,000 below the cap, so it commits q = x = 16,000 for each retained identity. Removing exactly one of five
	// is what the strict turnover boundary admits (3*removed = 3 < min(|O|,|S|) = 4; one of four would be at the boundary), and the changed
	// q is what a root and custody can only agree on if both fold the native output's re-quantization.
	xrepoNativeRawWeight = 16_000
)

// xrepoNativeRegistryAddress is the contracts test's mock validator registry and custody's deployment domain.
var xrepoNativeRegistryAddress = [20]byte{19: 0xB0}

var (
	xrepoNativeNetworkWord = vrschema.Keccak([]byte(xrepoNativeNetworkText))
	xrepoNativeChainWord   = vrword.U64(xrepoNativeChainID)
	xrepoNativeResult      = vrword.Keccak([]byte("xrepo/native-closure/primary-result"))
	xrepoNativeOrigin      = vrword.Keccak([]byte("xrepo/native-closure/origin"))
	xrepoNativeNextResult  = vrword.Keccak([]byte("xrepo/native-closure/next-result"))
	xrepoGenesis           = vrschema.Keccak([]byte("xrepo/native-closure/genesis"))
)

// xrepoNativeIdentity is one frozen identity record with the lot list it is folded over.
func xrepoNativeIdentity(t *testing.T, id, generation, weight, rawWeight uint64, exposure [32]byte, lots []uint64) handoffassign.Identity {
	t.Helper()
	member := vrhandofffix.NewMember(t, byte(id), byte(0x20+id))
	var staking [32]byte
	new(big.Int).SetUint64(id).FillBytes(staking[24:])
	payee := make([]byte, handoffassign.PayeeLen)
	payee[0], payee[handoffassign.PayeeLen-1] = 0x9a, byte(id)
	return handoffassign.Identity{StakingID: staking[:], Generation: generation, RootNodeID: member.Root, RootKey: member.RK.Pub,
		EVMNodeID: member.EVM, EVMKey: member.EK.Pub, Weight: weight, RawWeight: rawWeight, OperatorPayee: payee, ExposureDigest: exposure[:]}
}

// xrepoNativeIdentitiesJSON renders the records the way the contracts test seeds and reserves them.
func xrepoNativeIdentitiesJSON(t *testing.T, ids []handoffassign.Identity) []xreponative.IdentityJSON {
	t.Helper()
	out := make([]xreponative.IdentityJSON, len(ids))
	for i, id := range ids {
		custodyID, err := possign.CustodyID(id.StakingID)
		require.NoError(t, err)
		out[i] = xreponative.IdentityJSON{ID: custodyID, Generation: id.Generation, RootNodeID: id.RootNodeID, RootKey: xreponative.Hex(id.RootKey),
			EVMNodeID: id.EVMNodeID, EVMKey: xreponative.Hex(id.EVMKey), OperatorPayee: xreponative.Hex(id.OperatorPayee), Weight: id.Weight,
			RawWeight: id.RawWeight, LotIDs: []uint64{custodyID}, ExposureDigest: xreponative.Hex(id.ExposureDigest)}
	}
	return out
}

// The contracts pin the existing native-closure vector. Its signed historical
// witness inputs were exported from integration 59f75f546f6406dfed1cb63c36746b236abd222c,
// which also reproduced the committed vector. Keep these inputs fixed so this
// cross-repository closure test is independent of future EVM leader algorithms.
type nativeClosureWitnessInputs struct {
	_         struct{} `cbor:",toarray"`
	Genesis   *types.RootTrustBaseV1
	Config    *types.PartitionDescriptionRecord
	Envelope  []byte
	Witnesses [][]byte
}

func readNativeClosureWitnessInputs(t *testing.T) (nativeClosureWitnessInputs, *q3format.History, []handoffdelivery.WitnessV3) {
	t.Helper()
	raw, err := os.ReadFile("testdata/go-native-closure-witness-inputs.cbor")
	require.NoError(t, err)
	var input nativeClosureWitnessInputs
	require.NoError(t, types.Cbor.Unmarshal(raw, &input))
	history, err := q3format.NewHistory(input.Genesis)
	require.NoError(t, err)
	envelope, err := q3format.DecodeEnvelope(input.Envelope)
	require.NoError(t, err)
	history, err = history.VerifyEnvelope(envelope)
	require.NoError(t, err)
	require.Len(t, input.Witnesses, 3)
	witnesses := make([]handoffdelivery.WitnessV3, len(input.Witnesses))
	for i, raw := range input.Witnesses {
		witness, ok := handoffdelivery.DecodeWitnessV3(raw)
		require.True(t, ok)
		witnesses[i] = witness
	}
	return input, history, witnesses
}

// xrepoWitnessSource serves the witnesses by the epoch they open (the proposer asks for closedEpoch+1).
type xrepoWitnessSource map[uint64][]byte

func (w xrepoWitnessSource) ClosureWitness(_ context.Context, epoch uint64) ([]byte, error) {
	raw, ok := w[epoch]
	if !ok {
		return nil, fmt.Errorf("no witness of epoch %d", epoch)
	}
	return raw, nil
}

// HandoffBundle is unused: every witness here is a canonical V3 witness, which the proposer prefers over the decoded bundle.
func (w xrepoWitnessSource) HandoffBundle(context.Context, uint64) (*handoffdelivery.Bundle, error) {
	return nil, fmt.Errorf("the vector serves canonical witnesses")
}

// xrepoWitnessTrust is the root's trust-base store over the chain the witnesses belong to: the trust base and signing configuration of
// each closed epoch come from the verified history, exactly what the proposer reads in production.
type xrepoWitnessTrust struct{ history *q3format.History }

func (w xrepoWitnessTrust) GetByEpoch(epoch uint64) (*types.RootTrustBaseV1, error) {
	entry, err := w.history.ForEpoch(epoch)
	if err != nil {
		return nil, err
	}
	return entry.Projection(), nil
}

func (w xrepoWitnessTrust) SigningConfig(epoch uint64) (votesig.Config, error) {
	return w.history.Signing(epoch)
}

// xrepoRetained is the root's retained candidate store, by the body id its commit named, as the acknowledgement projection reads it.
type xrepoRetained map[string][]byte

func (r xrepoRetained) HandoffCandidate(body []byte) ([]byte, error) { return r[string(body)], nil }

// xrepoProjected is one assignment as the validator registry derives it: the candidate, the configuration it installs and the retained
// candidate bytes the root stores for the acknowledgement and the closure.
type xrepoProjected struct {
	candidate  rootregistry.CandidateV6
	conf       *types.PartitionDescriptionRecord
	preimage   []byte
	identities []handoffassign.Identity
	bodyID     [32]byte
}

// xrepoProject is one validator-registry output: the registry's own admission and intent assembly over the installed configuration and
// the root's lifecycle context, then the successor the root installs and the retained candidate the root keeps.
func xrepoProject(t *testing.T, rc vrhandoff.RootContext, out vrhandoff.Output, activation uint64) xrepoProjected {
	t.Helper()
	c, err := vrhandoff.UnsignedCandidate(rc, out)
	require.NoError(t, err, "the registry projects its output")
	succ, err := rootregistry.V5Of(c).Successor()
	require.NoError(t, err)
	conf, err := epochtrust.Activate(succ, activation)
	require.NoError(t, err)
	require.Equal(t, out.Members, c.Identities, "the projection keeps the output's frozen records")
	preimage, err := c.Encode()
	require.NoError(t, err)
	return xrepoProjected{candidate: c, conf: conf, preimage: preimage, identities: c.Identities, bodyID: rc.Predecessor}
}

// xrepoProvenance is the retained committed candidate the root stores for a handoff: the registry's own candidate bytes under the body
// id its commit names, with the candidate digest and the root epoch of the install.
func xrepoProvenance(t *testing.T, p xrepoProjected, b byte, rootEpoch uint64) []byte {
	t.Helper()
	digest := sha256.Sum256(p.preimage)
	id := xrepoBody(b)
	raw, err := handoffassign.Provenance{RecordID: id[:], CandidateDigest: digest[:], RootEpoch: rootEpoch, Kind: p.candidate.Kind,
		Preimage: p.preimage}.Bytes()
	require.NoError(t, err)
	return raw
}

// xrepoOutput is VR's published output of the given members, with every digest VR computes over them.
func xrepoOutput(t *testing.T, dep rootregistry.Deployment, result vrword.Word, members, k []handoffassign.Identity,
	record vrschema.OutputRecord, limits vrschema.CommitteeLimits) vrhandoff.Output {
	t.Helper()
	membersDigest, err := vradmit.MembersDigestOf(members)
	require.NoError(t, err)
	kDigest, err := vradmit.MembersDigestOf(k)
	require.NoError(t, err)
	changes, err := vrschema.ChangesDigestOf(nil)
	require.NoError(t, err)
	s := vradmit.OutputState{ResultID: result, Network: dep.NetworkWord, OpenOutput: result, LastAcked: record.Predecessor,
		Limits: limits, Status: vrschema.Status{KnownRootEpoch: 1}, Output: record}
	o := &s.Output
	o.MembersDigest, o.KDigest, o.ChangesDigest = membersDigest, kDigest, changes
	o.OutputCommit = vrschema.OutputCommit(vrschema.OutputCommitInput{Network: s.Network, ChainID: dep.ChainID, Registry: dep.Registry, ResultID: result,
		Predecessor: o.Predecessor, Attempt: o.Attempt, ModuleTag: o.ModuleTag, Native: o.Native, SnapshotDigest: o.SnapshotDigest, PolicyDigest: o.PolicyDigest,
		MembersDigest: o.MembersDigest, KDigest: o.KDigest, ChangesDigest: o.ChangesDigest})
	return vrhandoff.Output{State: s, Members: append([]handoffassign.Identity(nil), members...)}
}

// xrepoClosureProposer is the proposer over the verified witnesses of the given history.
func xrepoClosureProposer(t *testing.T, store *partitions.Orchestration, witnesses xrepoWitnessSource,
	history *q3format.History) (posclosure.Proposer, storage.PosDeployment) {
	t.Helper()
	dep := storage.PosDeployment{RootNetwork: xrepoNativeRootNetwork, Deployment: handoffassign.Deployment{NetworkWord: xrepoNativeNetworkWord,
		ChainID: xrepoNativeChainWord, Custody: xrepoNativeRegistryAddress}}
	authority := posclosure.New(posclosure.History{Partition: q3fixture.PartitionID, Shard: types.ShardID{},
		TrustBases: xrepoWitnessTrust{history: history}, Orchestration: poshistory.OrchestrationHistory{Orchestration: store}})
	return posclosure.Proposer{Source: witnesses, Authority: authority, Deployment: dep, Registry: true}, dep
}

// xrepoNativeBuild drives the whole history and returns the file this repository commits.
func xrepoNativeBuild(t *testing.T) xreponative.Vector {
	t.Helper()

	// The incumbent identities: four bonded at 20,000 raw weight, each holding the genesis lot its id names. Custody's compact genesis
	// seat folds over the registry exposure of the genesis result, exactly as custody computes it for a registry deployment.
	g := make([]handoffassign.Identity, 0, 5)
	for id := uint64(1); id <= 5; id++ {
		exp := vrschema.PoaExposureDigest(xrepoNativeNetworkWord, xrepoNativeChainWord, xrepoNativeRegistryAddress, rootregistry.GenesisResult, id)
		g = append(g, xrepoNativeIdentity(t, id, 1, xrepoNativeRawWeight, xrepoNativeRawWeight, exp, []uint64{id}))
	}
	// The elected primary: the same four with their quantized weights.
	raw := make([]uint64, len(g))
	for i := range g {
		raw[i] = g[i].RawWeight
	}
	q, _, err := handoffassign.Quantize(raw, 65_536)
	require.NoError(t, err)
	require.EqualValues(t, 8_000, q[0], "five at 16,000 raw weight quantize to 8,000 each")
	p := make([]handoffassign.Identity, 0, 5)
	for i, id := range g {
		p = append(p, xrepoNativeIdentity(t, uint64(i+1), id.Generation, q[i], id.RawWeight, evmassign.LotsDigest([]uint64{uint64(i + 1)}), []uint64{uint64(i + 1)}))
	}
	require.NoError(t, handoffassign.CheckQuantized(p), "an elected primary commits the quantization of its raw weights")

	// The native output after a removal: the retained four, re-quantized by the same rule the election and the root's checks use. The
	// retained identities keep their generation, keys, payee and lot; only q changes (16,000 instead of the primary's 8,000).
	nativeResultID := vrschema.NativeResultID(xrepoNativeNetworkWord, xrepoNativeChainWord, xrepoNativeRegistryAddress, xrepoNativeResult,
		xrepoNativeAttempt, xrepoNativeOrigin)
	removed := p[:4]
	rawAfter := make([]uint64, len(removed))
	for i := range removed {
		rawAfter[i] = removed[i].RawWeight
	}
	qAfter, _, err := handoffassign.Quantize(rawAfter, 65_536)
	require.NoError(t, err)
	require.NotEqual(t, qAfter[0], removed[0].Weight, "the removal changes the retained identities' quantized weight")
	require.EqualValues(t, xrepoNativeRawWeight, qAfter[0], "four at 16,000 stay below the cap, so the native output commits q = x")
	native := make([]handoffassign.Identity, 0, len(removed))
	for i, id := range removed {
		lot := uint64(i + 1)
		native = append(native, xrepoNativeIdentity(t, lot, id.Generation, qAfter[i], id.RawWeight, evmassign.LotsDigest([]uint64{lot}), []uint64{lot}))
	}
	require.NoError(t, handoffassign.CheckQuantized(native), "the native output is the quantization of the retained raw weights")

	// The witness chain: three valid coupled V3 handoffs. Their candidates are the test's own (any valid assignment serves as the
	// terminal handoff); the assignments the root installs for each epoch are the registry's projections below.
	inputs, witnessHistory, witnesses := readNativeClosureWitnessInputs(t)

	// The root's committed history: the genesis baseline, then the primary and the native output as installed assignments, each retained
	// under the body id its handoff names so the acknowledgement and the closure read the registry's own candidate.
	store, err := partitions.NewOrchestration(xrepoNativeRootNetwork, filepath.Join(t.TempDir(), "orchestration.db"), logger.New(t), partitions.WithNoSync())
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, store.Close()) })
	require.NoError(t, store.AddShardConfig(inputs.Config))
	require.NoError(t, store.SetGenesisIdentities(q3fixture.PartitionID, types.ShardID{}, g))
	shard := types.PartitionShardID{PartitionID: q3fixture.PartitionID, ShardID: types.ShardID{}.Key()}
	fold := func(installed *types.PartitionDescriptionRecord, successorRootEpoch uint64) rootregistry.FoldInput {
		return rootregistry.FoldContext{Network: xrepoNativeRootNetwork, SuccessorRootEpoch: successorRootEpoch,
			Installed:        map[types.PartitionShardID]*types.PartitionDescriptionRecord{shard: installed},
			EVMPartition:     q3fixture.PartitionID,
			ControlPartition: handoffstate.D4ControlPartition,
		}.Input()
	}
	dep := rootregistry.Deployment{RootNetwork: xrepoNativeRootNetwork, NetworkWord: xrepoNativeNetworkWord, ChainID: xrepoNativeChainWord,
		Registry: xrepoNativeRegistryAddress, RegistryCode: vrschema.Keccak([]byte("xrepo/native-closure/registry-code"))}
	// A native release is a RegistryChange of the output the registry publishes; the vector's native output carries none (the removal is
	// the admission's own identity change), so both outputs publish the same empty change set.
	lifecycleP, err := storage.LifecycleFor(store, q3fixture.PartitionID, types.ShardID{}, 0, inputs.Config)
	require.NoError(t, err)
	primary := xrepoProject(t, vrhandoff.RootContext{Deployment: dep, Genesis: xrepoGenesis, RootEpoch: 2, Predecessor: xrepoBody(0x51),
		Attempt: 1, AttemptOpenRound: 2, Installed: inputs.Config, Lifecycle: lifecycleP, Fold: fold(inputs.Config, 2)},
		xrepoOutput(t, dep, xrepoNativeResult, p, lifecycleP.Incumbent, vrschema.OutputRecord{State: vrschema.OutPublished, Attempt: 1,
			ReservedProgress: 100, ExpiresAtProgress: 100 + vrschema.Lifetime, Predecessor: rootregistry.GenesisResult, SourceModule: [20]byte{0xa0, 19: 1},
			ModuleTag: vrschema.PoaModuleTag, SnapshotDigest: vrschema.Keccak([]byte("xrepo/native-closure/snapshot")),
			PolicyDigest: vrschema.Keccak([]byte("xrepo/native-closure/policy"))}, vrschema.CommitteeLimits{NMin: 4, NTarget: 4, NMax: 7}),
		witnesses[0].Proof.Record.ActivationRound)
	require.NoError(t, store.InstallDerivedShardConfig(primary.conf, xrepoProvenance(t, primary, 0x51, 2)))

	lifecycleJ, err := storage.LifecycleFor(store, q3fixture.PartitionID, types.ShardID{}, 1, primary.conf)
	require.NoError(t, err)
	// The native output keeps the registry-native module words and carries zero snapshot and policy digests (a native repair output is the
	// registry's own, not an election's); its predecessor is the primary's result it repairs.
	nativeOut := xrepoOutput(t, dep, nativeResultID, native, lifecycleJ.Incumbent, vrschema.OutputRecord{State: vrschema.OutPublished,
		Attempt: xrepoNativeAttempt, ReservedProgress: 100, ExpiresAtProgress: 100 + vrschema.Lifetime, Predecessor: xrepoNativeResult,
		ModuleTag: vrschema.RegistryNative, Native: true}, vrschema.CommitteeLimits{NMin: 4, NTarget: 4, NMax: 7})
	nativeAssignment := xrepoProject(t, vrhandoff.RootContext{Deployment: dep, Genesis: xrepoGenesis, RootEpoch: 3, Predecessor: xrepoBody(0x4a),
		Attempt: xrepoNativeAttempt, AttemptOpenRound: 10, Installed: primary.conf, Lifecycle: lifecycleJ, Fold: fold(primary.conf, 3)},
		nativeOut, witnesses[1].Proof.Record.ActivationRound)
	require.NoError(t, store.InstallDerivedShardConfig(nativeAssignment.conf, xrepoProvenance(t, nativeAssignment, 0x4a, 3)))

	genesisIDs, genesisHash, err := store.AcknowledgedIdentities(q3fixture.PartitionID, types.ShardID{}, 0)
	require.NoError(t, err)
	require.Equal(t, g, genesisIDs, "the store reports the genesis identities custody was deployed with")
	history := poshistory.OrchestrationHistory{Orchestration: store}
	primaryID, err := history.CustodyAssignmentID(q3fixture.PartitionID, types.ShardID{}, 1)
	require.NoError(t, err)
	require.Equal(t, possign.PrimaryAssignmentID(xrepoNativeResult), primaryID, "an election result's custody key")
	nativeIDs, _, err := store.AcknowledgedIdentities(q3fixture.PartitionID, types.ShardID{}, 2)
	require.NoError(t, err)
	nativeAssignmentID, err := history.CustodyAssignmentID(q3fixture.PartitionID, types.ShardID{}, 2)
	require.NoError(t, err)
	require.Equal(t, possign.PrimaryAssignmentID(nativeResultID), nativeAssignmentID, "a native output's custody key is derived from its result")
	require.Equal(t, native, nativeIDs, "the store acknowledges the registry's native output")
	require.Equal(t, nativeAssignment.identities, nativeIDs, "and the retained candidate is that same output")

	// The ClosureProposer over the verified witnesses. Per epoch, `Assignment(H)` reads the configuration installed when H was ordered
	// and the identity records of the epoch it opens: the genesis baseline, the primary, the native output.
	proposer, posDep := xrepoClosureProposer(t, store, xrepoWitnessSource{2: inputs.Witnesses[0], 3: inputs.Witnesses[1], 4: inputs.Witnesses[2]}, witnessHistory)
	closures := make([]storage.ClosureData, 0, 3)
	for _, closed := range []struct {
		epoch, orderingEpoch, round uint64
		id                          [32]byte
		ids                         []handoffassign.Identity
	}{{1, 2, witnesses[0].Proof.CommitQC.LedgerCommitInfo.RootChainRoundNumber, genesisHash, g}, {2, 3, witnesses[1].Proof.CommitQC.LedgerCommitInfo.RootChainRoundNumber, primaryID, primary.identities},
		{3, 4, witnesses[2].Proof.CommitQC.LedgerCommitInfo.RootChainRoundNumber, nativeAssignmentID, nativeAssignment.identities}} {
		control, rawWitness, err := proposer.Closure(closed.epoch, closed.orderingEpoch, closed.round)
		require.NoError(t, err, "closure of epoch %d", closed.epoch)
		require.True(t, control.Registry, "a registry chain's closure is a registry control")
		require.NotEmpty(t, rawWitness)
		data, err := storage.DecodeClosureData(control.Data)
		require.NoError(t, err)
		require.Equal(t, closed.id, data.AssignmentID, "epoch %d: the assignment custody holds", closed.epoch)
		expectExposure, err := evmassign.AssignmentExposureDigest(posDep.Deployment, closed.id, closed.ids)
		require.NoError(t, err)
		expectKeys, err := evmassign.KeyHistoryDigest(closed.ids)
		require.NoError(t, err)
		require.Equal(t, expectExposure, data.ExposureDigest, "epoch %d: the exposure digest custody stored", closed.epoch)
		require.Equal(t, expectKeys, data.KeyHistoryDigest, "epoch %d: the key-history digest custody stored", closed.epoch)
		closures = append(closures, data)
	}

	// The root's record stream for the four epochs: G -> P -> J -> next. H of each handoff is ordered in the epoch before it, and the
	// successor's first ordinary block ends the freeze, makes the closed epoch's liability outstanding and leaves the handoff pending
	// until the EVM acknowledges it. Each acknowledgement is the VR generation's: the Ack and, immediately after it, the Boundary.
	const (
		hPrimary = 4  // H of G -> P, in root epoch 1
		hNative  = 12 // H of P -> J, in root epoch 2
		hNext    = 20 // H of J -> next, in root epoch 3
		t0       = 604_900
	)
	retained := xrepoRetained{string(primary.bodyID[:]): primary.preimage, string(nativeAssignment.bodyID[:]): nativeAssignment.preimage}
	state := rootrecords.NewState(1, xrepoNativeGenesisRounds)
	var recs []rootrecords.Record
	commit := func(h, nextEpoch, nextFirst uint64, body [32]byte) {
		state2, err := state.Commit(h, nextEpoch, nextFirst, true, body)
		require.NoError(t, err)
		state = state2
	}
	block := func(epoch, round uint64) {
		state2, err := state.Block(epoch, round)
		require.NoError(t, err)
		state = state2
	}
	closeEpoch := func(epoch uint64, data storage.ClosureData, round, ts uint64) {
		state2, r, err := state.Close(epoch, data.Encode(), round, ts)
		require.NoError(t, err)
		state, recs = state2, append(recs, r)
	}
	// acknowledge projects the acknowledgement of the pending handoff the way the production VR projection (posStep.ackVR) does: it
	// decodes the retained candidate of the body the commit named, requires the staged result to be the candidate's (ackVR's first
	// check), and appends AckBoundary's pair — the Ack and, immediately after it, the result's Boundary. ackVR itself is not callable
	// from here: it is a method of core/rootchain/consensus/storage's unexported step type, exported only to that package's own tests,
	// and core may not import evm (scripts/ci/check-core-imports), so the two worlds meet in this package instead.
	acknowledge := func(stagedBody [32]byte, stagedResult vrword.Word, round, ts, evmEpoch uint64) {
		preimage, ok := retained[string(stagedBody[:])]
		require.True(t, ok, "the handoff's retained candidate")
		c, err := handoffassign.DecodeCommittedCandidate(preimage)
		require.NoError(t, err)
		require.Equal(t, stagedResult, c.ResultID(), "the staged result is the retained candidate's")
		assignmentID, err := c.AssignmentID()
		require.NoError(t, err)
		after, ak, err := state.AckBoundary(round, ts, [32]byte(c.ResultID()), assignmentID, evmEpoch, 0)
		require.NoError(t, err)
		require.Len(t, ak, 2, "a VR acknowledgement is the Ack and its Boundary")
		require.Equal(t, rootrecords.KindAck, ak[0].Kind)
		require.Equal(t, rootrecords.KindBoundary, ak[1].Kind)
		require.Equal(t, ak[0].ID, ak[1].Predecessor, "the Boundary follows the Ack")
		state, recs = after, append(recs, ak...)
	}
	commit(hPrimary, 2, 7, primary.bodyID)
	block(2, 7)
	closeEpoch(1, closures[0], 7, t0) // G
	acknowledge(primary.bodyID, xrepoNativeResult, 8, t0+1, primary.conf.Epoch)
	commit(hNative, 3, 15, nativeAssignment.bodyID)
	block(3, 15)
	closeEpoch(2, closures[1], 15, t0+2) // P
	acknowledge(nativeAssignment.bodyID, nativeResultID, 16, t0+3, nativeAssignment.conf.Epoch)
	commit(hNext, 4, 23, witnessHistory.Tip().BodyID())
	block(4, 23)
	closeEpoch(3, closures[2], 23, t0+4) // J, the native assignment
	require.Len(t, recs, 7)
	require.Equal(t, []rootrecords.Kind{rootrecords.KindClosure, rootrecords.KindAck, rootrecords.KindBoundary, rootrecords.KindClosure,
		rootrecords.KindAck, rootrecords.KindBoundary, rootrecords.KindClosure}, kinds(recs))
	require.NoError(t, rootrecords.Verify(recs))

	doc := xreponative.Vector{Format: "UNICITY_XREPO_GO_NATIVE_CLOSURE/v1",
		Note: "Produced by bft-core (XREPO_UPDATE=1 go test ./xrepo -run XRepoNativeClosure). A validator-registry " +
			"native repair output after a removal that changes the retained identities' quantized weights: the candidates are the registry's own " +
			"projections (evm/registry/handoff.UnsignedCandidate), the acknowledgements are the production VR projection (posStep.ackVR's " +
			"AckBoundary pair: the Ack and, immediately after it, its Boundary), " +
			"and the ids and both closure digests are the root's Orchestration store's (poshistory) and the ClosureProposer's over verified V3 " +
			"witnesses. Custody must apply the records verbatim (unicity-pos-contracts test/p85/XRepoNativeClosure.t.sol). Do not edit by hand.",
		GenesisAssignmentID: xreponative.Hex(genesisHash[:]),
		Primary: xreponative.HandoffJSON{Name: "primary", ResultID: xreponative.Hex(xrepoNativeResult[:]), AssignmentID: xreponative.Hex(primaryID[:]),
			RootEpoch: 2, EVMEpoch: primary.conf.Epoch, Identities: xrepoNativeIdentitiesJSON(t, primary.identities)},
		Native: xreponative.HandoffJSON{Name: "native", ResultID: xreponative.Hex(nativeResultID[:]), AssignmentID: xreponative.Hex(nativeAssignmentID[:]),
			RootEpoch: 3, EVMEpoch: nativeAssignment.conf.Epoch, Attempt: xrepoNativeAttempt, Origin: xreponative.Hex(xrepoNativeOrigin[:]),
			Identities: xrepoNativeIdentitiesJSON(t, nativeAssignment.identities)},
		Closure: xreponative.ClosureDataJSON{AssignmentID: xreponative.Hex(closures[2].AssignmentID[:]), HRound: closures[2].HRound,
			HRecordID: xreponative.Hex(closures[2].HRecordID[:]), TerminalRoot: xreponative.Hex(closures[2].TerminalRoot[:]),
			ExposureDigest: xreponative.Hex(closures[2].ExposureDigest[:]), KeyDigest: xreponative.Hex(closures[2].KeyHistoryDigest[:])}}
	doc.Deployment.NetworkWord = xreponative.Hex(xrepoNativeNetworkWord[:])
	doc.Deployment.ChainID = xrepoNativeChainID
	doc.Deployment.Registry = xreponative.Hex(xrepoNativeRegistryAddress[:])
	doc.Next.ResultID = xreponative.Hex(xrepoNativeNextResult[:])
	doc.Next.Attempt = xrepoNativeNextAttempt
	for _, r := range recs {
		doc.Records = append(doc.Records, xreponative.RecordOf(r))
	}
	return doc
}

// TestXRepoNativeClosureVectorIsTheCommittedFile pins the file the contracts replay byte for byte:
// XREPO_UPDATE=1 go test ./xrepo -run XRepoNativeClosure rewrites it, and the copy in unicity-pos-contracts
// must then be replaced.
func TestXRepoNativeClosureVectorIsTheCommittedFile(t *testing.T) {
	got, err := xreponative.Encode(xrepoNativeBuild(t))
	require.NoError(t, err)
	if os.Getenv("XREPO_UPDATE") == "1" {
		require.NoError(t, os.WriteFile(nativeClosurePath, got, 0o644))
	}
	want, err := os.ReadFile(nativeClosurePath)
	require.NoError(t, err)
	require.Equal(t, string(want), string(got), "the native closure vector changed: regenerate with XREPO_UPDATE=1 and replay it in unicity-pos-contracts")
}

// xrepoBody is the 32-byte body id of the handoff that installs an assignment (the commit's key and the retained candidate's name).
func xrepoBody(b byte) (out [32]byte) { out[0] = b; return out }

// kinds is the record kinds of a stream.
func kinds(recs []rootrecords.Record) []rootrecords.Kind {
	out := make([]rootrecords.Kind, len(recs))
	for i := range recs {
		out[i] = recs[i].Kind
	}
	return out
}

// TestTheNativeClosureNamesCustodysWords states the two claims the contracts test relies on, from the committed file alone: the native
// assignment id is derived from its result (custody's native reservation keys it so), and the closure of it names that id with an exposure
// digest folded over the re-quantized weights custody receives in the members of reserveNative.
func TestTheNativeClosureNamesCustodysWords(t *testing.T) {
	raw, err := os.ReadFile(nativeClosurePath)
	require.NoError(t, err)
	var doc xreponative.Vector
	require.NoError(t, json.Unmarshal(raw, &doc))
	require.Equal(t, "UNICITY_XREPO_GO_NATIVE_CLOSURE/v1", doc.Format)
	result := h32(t, doc.Native.ResultID)
	nativeID := h32(t, doc.Native.AssignmentID)
	require.Equal(t, possign.PrimaryAssignmentID(result), nativeID, "custody keys a native assignment by its result")
	require.Equal(t, nativeID, h32(t, doc.Closure.AssignmentID), "the later closure names the native assignment")
	require.NotEqual(t, doc.Native.AssignmentID, doc.Primary.AssignmentID, "the native output is another assignment than the primary it replaces")
	require.Len(t, doc.Primary.Identities, 5, "the genesis and the primary are five seats")
	require.Len(t, doc.Native.Identities, 4, "one of the five identities was removed")
	require.Equal(t, doc.Native.Identities[0].Weight, doc.Native.Identities[0].RawWeight, "below the cap q = x")
	require.NotEqual(t, doc.Primary.Identities[0].Weight, doc.Primary.Identities[0].RawWeight, "the elected primary was quantized")
	require.NotEqual(t, doc.Native.Identities[0].Weight, doc.Primary.Identities[0].Weight, "the removal changes the retained identities' q")
	var ids []handoffassign.Identity
	for _, x := range doc.Native.Identities {
		var staking [32]byte
		new(big.Int).SetUint64(x.ID).FillBytes(staking[24:])
		ids = append(ids, handoffassign.Identity{StakingID: staking[:], Generation: x.Generation, RootNodeID: x.RootNodeID, RootKey: unhex(t, x.RootKey),
			EVMNodeID: x.EVMNodeID, EVMKey: unhex(t, x.EVMKey), Weight: x.Weight, RawWeight: x.RawWeight, OperatorPayee: unhex(t, x.OperatorPayee),
			ExposureDigest: unhex(t, x.ExposureDigest)})
	}
	exposure, err := evmassign.AssignmentExposureDigest(handoffassign.Deployment{NetworkWord: h32(t, doc.Deployment.NetworkWord),
		ChainID: vrword.U64(doc.Deployment.ChainID), Custody: xrepoNativeRegistryAddress}, nativeID, ids)
	require.NoError(t, err)
	require.Equal(t, hx(exposure[:]), doc.Closure.ExposureDigest, "the closure's exposure digest is the fold over the native output's q")
	// The records are the root's VR acknowledgements: every acknowledgement is the Ack and, immediately after it, the result's Boundary.
	kinds := make([]uint8, len(doc.Records))
	for i, r := range doc.Records {
		kinds[i] = r.Kind
	}
	require.Equal(t, []uint8{4, 2, 6, 4, 2, 6, 4}, kinds, "Closure, Ack, Boundary, Closure, Ack, Boundary, Closure")
	names := make([]string, len(doc.Records))
	for i, r := range doc.Records {
		names[i] = r.KindName
	}
	require.Equal(t, []string{"Closure", "Ack", "Boundary", "Closure", "Ack", "Boundary", "Closure"}, names)
}
