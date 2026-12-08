package xrepo

import (
	"bytes"
	"context"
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
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/votesig"
	"github.com/unicitynetwork/bft-core/core/rootchain/partitions"
	"github.com/unicitynetwork/bft-core/core/rootrecords"
	possign "github.com/unicitynetwork/bft-core/core/signingauthority/possession"
	evmassign "github.com/unicitynetwork/bft-core/evm/assignment"
	posclosure "github.com/unicitynetwork/bft-core/evm/pos/closure"
	poshistory "github.com/unicitynetwork/bft-core/evm/pos/history"
	vrschema "github.com/unicitynetwork/bft-core/evm/registry/schema"
	"github.com/unicitynetwork/bft-core/internal/testutils/identityfix"
	"github.com/unicitynetwork/bft-core/internal/testutils/logger"
	"github.com/unicitynetwork/bft-core/internal/testutils/q3fixture"
	"github.com/unicitynetwork/bft-core/internal/testutils/vrhandofffix"
	"github.com/unicitynetwork/bft-go-base/types"
)

// The native-handoff closure vector: a validator-registry native repair output, published after a removal that changes the retained
// identities' quantized weights, together with the root records custody must apply for it: the Closure of the genesis assignment, the
// Ack that installs the elected primary, the Closure of the primary, the Ack that installs the native assignment and the later Closure of
// the native assignment. The ids and both closure digests are derived the way the root derives them in production: the ids through a real
// Orchestration store (poshistory.OrchestrationHistory) and the digests through the ClosureProposer over real, verified V3 witnesses.
//
// The deployment words are the contracts fixture's (test/p85/XRepoNativeClosure.t.sol): its network is keccak("p85-test-network"), its
// EVM chain id is forge's default 31337, and the mock validator registry the test etches at nativeRegistryAddress is custody's
// deployment domain, the address the exposure and native-assignment formulas name.
const nativeClosurePath = "testdata/go-native-closure.json"

const (
	nativeNetworkText   = "p85-test-network"
	nativeChainID       = 31337
	nativeRootNetwork   = 5
	nativeAttempt       = 7
	nativeNextAttempt   = 8
	nativeGenesisRounds = 1
	// nativeRawWeight is the raw bonded weight of every identity. Four of them total 80,000, above the quantization cap B = 65,536, so
	// the elected primary commits q = 10,000 each; removing one leaves 60,000, below the cap, so the native output commits q = 20,000
	// for the retained three. That is the case a root and custody can only agree on if both fold the native output's re-quantized q.
	nativeRawWeight = 20_000
)

// nativeRegistryAddress is the contracts test's mock validator registry and custody's deployment domain.
var nativeRegistryAddress = [20]byte{19: 0xB0}

var (
	nativeNetworkWord = vrschema.Keccak([]byte(nativeNetworkText))
	nativeChainWord   = vrword.U64(nativeChainID)
	nativeResult      = vrword.Keccak([]byte("xrepo/native-closure/primary-result"))
	nativeOrigin      = vrword.Keccak([]byte("xrepo/native-closure/origin"))
	nativeNextResult  = vrword.Keccak([]byte("xrepo/native-closure/next-result"))
)

type nativeIdentityJSON struct {
	ID             uint64   `json:"id"`
	Generation     uint64   `json:"generation"`
	RootNodeID     string   `json:"rootNodeId"`
	RootKey        string   `json:"rootKey"`
	EVMNodeID      string   `json:"evmNodeId"`
	EVMKey         string   `json:"evmKey"`
	OperatorPayee  string   `json:"operatorPayee"`
	Weight         uint64   `json:"weight"`
	RawWeight      uint64   `json:"rawWeight"`
	LotIDs         []uint64 `json:"lotIds"`
	ExposureDigest string   `json:"exposureDigest"`
}

// nativeHandoffJSON is one assignment of the history: the ids the root names it by, its EVM epoch and its frozen identity records.
type nativeHandoffJSON struct {
	Name         string               `json:"name"`
	ResultID     string               `json:"resultId"`
	AssignmentID string               `json:"assignmentId"`
	RootEpoch    uint64               `json:"rootEpoch"`
	EVMEpoch     uint64               `json:"evmEpoch"`
	Attempt      uint64               `json:"attempt,omitempty"`
	Origin       string               `json:"origin,omitempty"`
	Identities   []nativeIdentityJSON `json:"identities"`
}

// nativeClosureDataJSON is the exact ClosureData payload of the native assignment's record (192 bytes on the wire, see Records).
type nativeClosureDataJSON struct {
	AssignmentID   string `json:"assignmentId"`
	HRound         uint64 `json:"hRound"`
	HRecordID      string `json:"hRecordId"`
	TerminalRoot   string `json:"terminalRoot"`
	ExposureDigest string `json:"exposureDigest"`
	KeyDigest      string `json:"keyDigest"`
}

type nativeClosure struct {
	Format     string `json:"format"`
	Note       string `json:"note"`
	Deployment struct {
		NetworkWord string `json:"networkWord"`
		ChainID     uint64 `json:"chainId"`
		Registry    string `json:"registry"`
	} `json:"deployment"`
	GenesisAssignmentID string                `json:"genesisAssignmentId"`
	Primary             nativeHandoffJSON     `json:"primary"`
	Native              nativeHandoffJSON     `json:"native"`
	Closure             nativeClosureDataJSON `json:"closure"`
	Next                struct {
		ResultID string `json:"resultId"`
		Attempt  uint64 `json:"attempt"`
	} `json:"next"`
	Records []recordJSON `json:"records"`
}

// nativeIdentity is one frozen identity record with the lot list it is folded over.
func nativeIdentity(t *testing.T, id, generation, weight, rawWeight uint64, exposure [32]byte, lots []uint64) handoffassign.Identity {
	t.Helper()
	member := vrhandofffix.NewMember(t, byte(id), byte(0x20+id))
	var staking [32]byte
	new(big.Int).SetUint64(id).FillBytes(staking[24:])
	payee := make([]byte, handoffassign.PayeeLen)
	payee[0], payee[handoffassign.PayeeLen-1] = 0x9a, byte(id)
	return handoffassign.Identity{StakingID: staking[:], Generation: generation, RootNodeID: member.Root, RootKey: member.RK.Pub,
		EVMNodeID: member.EVM, EVMKey: member.EK.Pub, Weight: weight, RawWeight: rawWeight, OperatorPayee: payee, ExposureDigest: exposure[:]}
}

// nativeIdentitiesJSON renders the records the way the contracts test seeds and reserves them.
func nativeIdentitiesJSON(t *testing.T, ids []handoffassign.Identity) []nativeIdentityJSON {
	t.Helper()
	out := make([]nativeIdentityJSON, len(ids))
	for i, id := range ids {
		custodyID, err := possign.CustodyID(id.StakingID)
		require.NoError(t, err)
		out[i] = nativeIdentityJSON{ID: custodyID, Generation: id.Generation, RootNodeID: id.RootNodeID, RootKey: hx(id.RootKey),
			EVMNodeID: id.EVMNodeID, EVMKey: hx(id.EVMKey), OperatorPayee: hx(id.OperatorPayee), Weight: id.Weight, RawWeight: id.RawWeight,
			LotIDs: []uint64{custodyID}, ExposureDigest: hx(id.ExposureDigest)}
	}
	return out
}

// nativeWitness is the terminal handoff of the epoch it opens, as the canonical V3 witness the ClosureProposer verifies.
func nativeWitness(t *testing.T, f *q3fixture.Fixture) []byte {
	t.Helper()
	raw, err := handoffdelivery.EncodeWitnessV3(handoffdelivery.WitnessV3{Proof: f.Proof, Body: f.Body.Encode(), Snapshot: f.Snapshot, Candidate: f.Candidate})
	require.NoError(t, err)
	return raw
}

// witnessSource serves the witnesses by the epoch they open (the proposer asks for closedEpoch+1).
type witnessSource map[uint64][]byte

func (w witnessSource) ClosureWitness(_ context.Context, epoch uint64) ([]byte, error) {
	raw, ok := w[epoch]
	if !ok {
		return nil, fmt.Errorf("no witness of epoch %d", epoch)
	}
	return raw, nil
}

// HandoffBundle is unused: every witness here is a canonical V3 witness, which the proposer prefers over the decoded bundle.
func (w witnessSource) HandoffBundle(context.Context, uint64) (*handoffdelivery.Bundle, error) {
	return nil, fmt.Errorf("the vector serves canonical witnesses")
}

// witnessTrust is the root's trust-base store over the chain the witnesses belong to: the trust base and signing configuration of each
// closed epoch come from the verified history, exactly what the proposer reads in production.
type witnessTrust struct{ history *q3format.History }

func (w witnessTrust) GetByEpoch(epoch uint64) (*types.RootTrustBaseV1, error) {
	entry, err := w.history.ForEpoch(epoch)
	if err != nil {
		return nil, err
	}
	return entry.Projection(), nil
}

func (w witnessTrust) SigningConfig(epoch uint64) (votesig.Config, error) {
	return w.history.Signing(epoch)
}

// nativeProvenance is the retained committed candidate of a handoff that installed conf: the identity records the root's store reports
// for that shard epoch, and (for a primary) the election result custody keys the assignment under. A native output is such a primary: the
// registry publishes it under its result, so custody holds it under PrimaryAssignmentID(result).
func nativeProvenance(t *testing.T, conf *types.PartitionDescriptionRecord, ids []handoffassign.Identity, result [32]byte, recordByte byte, rootEpoch uint64) []byte {
	t.Helper()
	raw, err := types.Cbor.Marshal(conf)
	require.NoError(t, err)
	c := identityfix.Shaped(handoffassign.Candidate{Version: handoffassign.CandidateVersion, Predecessor: bytes.Repeat([]byte{recordByte}, 32),
		Attempt: 1, Assignment: raw, Identities: ids, Authorization: &handoffassign.Authorization{ResultID: bytes.Clone(result[:])}})
	prov, err := identityfix.ProvenanceFor(c, recordByte, rootEpoch)
	require.NoError(t, err)
	rawProv, err := prov.Bytes()
	require.NoError(t, err)
	return rawProv
}

// nativeBuild drives the whole history and returns the file this repository commits.
func nativeBuild(t *testing.T) nativeClosure {
	t.Helper()

	// The incumbent identities: four bonded at 20,000 raw weight, each holding the genesis lot its id names. Custody's compact genesis
	// seat folds over the registry exposure of the genesis result, exactly as custody computes it for a registry deployment.
	g := make([]handoffassign.Identity, 0, 4)
	for id := uint64(1); id <= 4; id++ {
		exp := vrschema.PoaExposureDigest(nativeNetworkWord, nativeChainWord, nativeRegistryAddress, rootregistry.GenesisResult, id)
		g = append(g, nativeIdentity(t, id, 1, nativeRawWeight, nativeRawWeight, exp, []uint64{id}))
	}
	// The elected primary: the same four with their quantized weights.
	raw := make([]uint64, len(g))
	for i := range g {
		raw[i] = g[i].RawWeight
	}
	q, _, err := handoffassign.Quantize(raw, 65_536)
	require.NoError(t, err)
	require.EqualValues(t, 10_000, q[0], "four at 20,000 raw weight quantize to 10,000 each")
	p := make([]handoffassign.Identity, 0, 4)
	for i, id := range g {
		p = append(p, nativeIdentity(t, uint64(i+1), id.Generation, q[i], id.RawWeight, evmassign.LotsDigest([]uint64{uint64(i + 1)}), []uint64{uint64(i + 1)}))
	}
	require.NoError(t, handoffassign.CheckQuantized(p), "an elected primary commits the quantization of its raw weights")

	// The native output after a removal: the retained three, re-quantized by the same rule the election and the root's checks use. The
	// retained identities keep their generation, keys, payee and lot; only q changes (20,000 instead of the primary's 10,000).
	nativeResultID := vrschema.NativeResultID(nativeNetworkWord, nativeChainWord, nativeRegistryAddress, nativeResult, nativeAttempt, nativeOrigin)
	removed := p[:3]
	rawAfter := make([]uint64, len(removed))
	for i := range removed {
		rawAfter[i] = removed[i].RawWeight
	}
	qAfter, _, err := handoffassign.Quantize(rawAfter, 65_536)
	require.NoError(t, err)
	require.NotEqual(t, qAfter[0], removed[0].Weight, "the removal changes the retained identities' quantized weight")
	native := make([]handoffassign.Identity, 0, len(removed))
	for i, id := range removed {
		lot := uint64(i + 1)
		native = append(native, nativeIdentity(t, lot, id.Generation, qAfter[i], id.RawWeight, evmassign.LotsDigest([]uint64{lot}), []uint64{lot}))
	}
	require.NoError(t, handoffassign.CheckQuantized(native), "the native output is the quantization of the retained raw weights")

	// The witness chain: three valid coupled V3 handoffs. Their candidates are the test's own (any valid assignment serves as the
	// terminal handoff); what the root's store reports for each epoch is the assignment above, which is what the digests are folded over.
	a := q3fixture.New(t, q3fixture.Options{Assignment: true, DeterministicSeed: 4_200})
	primaryConf, err := epochtrust.Activate(a.Successor, a.Proof.Record.ActivationRound)
	require.NoError(t, err)
	b := q3fixture.New(t, q3fixture.Options{Assignment: true, DeterministicSeed: 4_300, After: a, Installed: primaryConf})
	nativeConf, err := epochtrust.Activate(b.Successor, b.Proof.Record.ActivationRound)
	require.NoError(t, err)
	c := q3fixture.New(t, q3fixture.Options{Assignment: true, DeterministicSeed: 4_400, After: b, Installed: nativeConf})

	// The root's committed history: the genesis baseline, then the primary and the native output as installed assignments.
	store, err := partitions.NewOrchestration(nativeRootNetwork, filepath.Join(t.TempDir(), "orchestration.db"), logger.New(t), partitions.WithNoSync())
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, store.Close()) })
	require.NoError(t, store.AddShardConfig(a.ShardConf))
	require.NoError(t, store.SetGenesisIdentities(q3fixture.PartitionID, types.ShardID{}, g))
	require.NoError(t, store.InstallDerivedShardConfig(primaryConf, nativeProvenance(t, primaryConf, p, nativeResult, 0x51, 2)))
	require.NoError(t, store.InstallDerivedShardConfig(nativeConf, nativeProvenance(t, nativeConf, native, nativeResultID, 0x4a, 3)))

	genesisIDs, genesisHash, err := store.AcknowledgedIdentities(q3fixture.PartitionID, types.ShardID{}, 0)
	require.NoError(t, err)
	require.Equal(t, g, genesisIDs, "the store reports the genesis identities custody was deployed with")
	history := poshistory.OrchestrationHistory{Orchestration: store}
	primaryID, err := history.CustodyAssignmentID(q3fixture.PartitionID, types.ShardID{}, 1)
	require.NoError(t, err)
	require.Equal(t, possign.PrimaryAssignmentID(nativeResult), primaryID, "an election result's custody key")
	nativeIDs, _, err := store.AcknowledgedIdentities(q3fixture.PartitionID, types.ShardID{}, 2)
	require.NoError(t, err)
	require.Equal(t, native, nativeIDs)
	nativeAssignmentID, err := history.CustodyAssignmentID(q3fixture.PartitionID, types.ShardID{}, 2)
	require.NoError(t, err)
	require.Equal(t, possign.PrimaryAssignmentID(nativeResultID), nativeAssignmentID, "a native output's custody key is derived from its result")

	// The ClosureProposer over the verified witnesses. Per epoch, `Assignment(H)` reads the configuration installed when H was ordered
	// and the identity records of the epoch it opens: the genesis baseline, the primary, the native output.
	dep := storage.PosDeployment{RootNetwork: nativeRootNetwork, Deployment: handoffassign.Deployment{NetworkWord: nativeNetworkWord,
		ChainID: nativeChainWord, Custody: nativeRegistryAddress}}
	authority := posclosure.New(posclosure.History{Partition: q3fixture.PartitionID, Shard: types.ShardID{},
		TrustBases: witnessTrust{history: c.History}, Orchestration: history})
	proposer := posclosure.Proposer{Source: witnessSource{2: nativeWitness(t, a), 3: nativeWitness(t, b), 4: nativeWitness(t, c)},
		Authority: authority, Deployment: dep, Registry: true}

	closures := make([]storage.ClosureData, 0, 3)
	for _, closed := range []struct {
		epoch, orderingEpoch, round uint64
		id                          [32]byte
		ids                         []handoffassign.Identity
	}{{1, 2, a.CommitSealRound, genesisHash, g}, {2, 3, b.CommitSealRound, primaryID, p}, {3, 4, c.CommitSealRound, nativeAssignmentID, native}} {
		control, rawWitness, err := proposer.Closure(closed.epoch, closed.orderingEpoch, closed.round)
		require.NoError(t, err, "closure of epoch %d", closed.epoch)
		require.True(t, control.Registry, "a registry chain's closure is a registry control")
		require.NotEmpty(t, rawWitness)
		data, err := storage.DecodeClosureData(control.Data)
		require.NoError(t, err)
		require.Equal(t, closed.id, data.AssignmentID, "epoch %d: the assignment custody holds", closed.epoch)
		expectExposure, err := evmassign.AssignmentExposureDigest(dep.Deployment, closed.id, closed.ids)
		require.NoError(t, err)
		expectKeys, err := evmassign.KeyHistoryDigest(closed.ids)
		require.NoError(t, err)
		require.Equal(t, expectExposure, data.ExposureDigest, "epoch %d: the exposure digest custody stored", closed.epoch)
		require.Equal(t, expectKeys, data.KeyHistoryDigest, "epoch %d: the key-history digest custody stored", closed.epoch)
		closures = append(closures, data)
	}

	// The root's record stream for the four epochs: G -> P -> J -> next. H of each handoff is ordered in the epoch before it, and the
	// successor's first ordinary block ends the freeze, makes the closed epoch's liability outstanding and leaves the handoff pending
	// until the EVM acknowledges it.
	const (
		hPrimary = 4  // H of G -> P, in root epoch 1
		hNative  = 12 // H of P -> J, in root epoch 2
		hNext    = 20 // H of J -> next, in root epoch 3
		t0       = 604_900
	)
	state := rootrecords.NewState(1, nativeGenesisRounds)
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
	var recs []rootrecords.Record
	closeEpoch := func(epoch uint64, data storage.ClosureData, round, ts uint64) {
		state2, r, err := state.Close(epoch, data.Encode(), round, ts)
		require.NoError(t, err)
		state, recs = state2, append(recs, r)
	}
	ack := func(round, ts uint64, result, assignment [32]byte) {
		state2, r, err := state.Ack(round, ts, result, assignment, 0)
		require.NoError(t, err)
		state, recs = state2, append(recs, r)
	}
	commit(hPrimary, 2, 7, a.Body.Identity())
	block(2, 7)
	closeEpoch(1, closures[0], 7, t0)     // G
	ack(8, t0+1, nativeResult, primaryID) // P is acknowledged
	commit(hNative, 3, 15, b.Body.Identity())
	block(3, 15)
	closeEpoch(2, closures[1], 15, t0+2)              // P
	ack(16, t0+3, nativeResultID, nativeAssignmentID) // J, the native output
	commit(hNext, 4, 23, c.Body.Identity())
	block(4, 23)
	closeEpoch(3, closures[2], 23, t0+4) // J, the native assignment
	require.Len(t, recs, 5)
	require.Equal(t, rootrecords.KindClosure, recs[0].Kind)
	require.Equal(t, rootrecords.KindAck, recs[1].Kind)
	require.Equal(t, rootrecords.KindClosure, recs[2].Kind)
	require.Equal(t, rootrecords.KindAck, recs[3].Kind)
	require.Equal(t, rootrecords.KindClosure, recs[4].Kind)
	require.NoError(t, rootrecords.Verify(recs))

	doc := nativeClosure{Format: "UNICITY_XREPO_GO_NATIVE_CLOSURE/v1",
		Note: "Produced by bft-core (XREPO_UPDATE=1 go test ./xrepo -run NativeClosure). A validator-registry native repair output after a removal " +
			"that changes the retained identities' quantized weights: the ids are the root's Orchestration store's (poshistory) and both closure " +
			"digests are the ClosureProposer's over verified V3 witnesses. Custody must apply the records verbatim (unicity-pos-contracts " +
			"test/p85/XRepoNativeClosure.t.sol). Do not edit by hand.",
		GenesisAssignmentID: hx(genesisHash[:]),
		Primary:             nativeHandoffJSON{Name: "primary", ResultID: hx(nativeResult[:]), AssignmentID: hx(primaryID[:]), RootEpoch: 2, EVMEpoch: 2, Identities: nativeIdentitiesJSON(t, p)},
		Native:              nativeHandoffJSON{Name: "native", ResultID: hx(nativeResultID[:]), AssignmentID: hx(nativeAssignmentID[:]), RootEpoch: 3, EVMEpoch: 3, Attempt: nativeAttempt, Origin: hx(nativeOrigin[:]), Identities: nativeIdentitiesJSON(t, native)},
		Closure: nativeClosureDataJSON{AssignmentID: hx(closures[2].AssignmentID[:]), HRound: closures[2].HRound, HRecordID: hx(closures[2].HRecordID[:]),
			TerminalRoot: hx(closures[2].TerminalRoot[:]), ExposureDigest: hx(closures[2].ExposureDigest[:]), KeyDigest: hx(closures[2].KeyHistoryDigest[:])}}
	doc.Deployment.NetworkWord = hx(nativeNetworkWord[:])
	doc.Deployment.ChainID = nativeChainID
	doc.Deployment.Registry = hx(nativeRegistryAddress[:])
	doc.Next.ResultID = hx(nativeNextResult[:])
	doc.Next.Attempt = nativeNextAttempt
	for _, r := range recs {
		doc.Records = append(doc.Records, recordOf(r))
	}
	return doc
}

// TestTheRootsNativeClosureRecordsAreTheCommittedVectors pins the file the contracts replay byte for byte:
// XREPO_UPDATE=1 go test ./xrepo -run NativeClosure rewrites it, and the copy in unicity-pos-contracts must then be replaced.
func TestTheRootsNativeClosureRecordsAreTheCommittedVectors(t *testing.T) {
	got := encode(t, nativeBuild(t))
	if os.Getenv("XREPO_UPDATE") == "1" {
		require.NoError(t, os.WriteFile(nativeClosurePath, got, 0o644))
	}
	want, err := os.ReadFile(nativeClosurePath)
	require.NoError(t, err)
	require.Equal(t, string(want), string(got), "the native closure vector changed: regenerate with XREPO_UPDATE=1 and replay it in unicity-pos-contracts")
}

// TestTheNativeClosureNamesCustodysWords states the two claims the contracts test relies on, from the committed file alone: the native
// assignment id is derived from its result (custody's native reservation keys it so), and the closure of it names that id with an exposure
// digest folded over the re-quantized weights custody receives in the members of reserveNative.
func TestTheNativeClosureNamesCustodysWords(t *testing.T) {
	raw, err := os.ReadFile(nativeClosurePath)
	require.NoError(t, err)
	var doc nativeClosure
	require.NoError(t, json.Unmarshal(raw, &doc))
	result := h32(t, doc.Native.ResultID)
	nativeID := h32(t, doc.Native.AssignmentID)
	require.Equal(t, possign.PrimaryAssignmentID(result), nativeID, "custody keys a native assignment by its result")
	require.Equal(t, nativeID, h32(t, doc.Closure.AssignmentID), "the later closure names the native assignment")
	require.NotEqual(t, doc.Native.AssignmentID, doc.Primary.AssignmentID, "the native output is another assignment than the primary it replaces")
	require.Len(t, doc.Native.Identities, 3, "one of the four identities was removed")
	require.Equal(t, doc.Native.Identities[0].Weight, doc.Native.Identities[0].RawWeight, "below the cap q = x")
	require.NotEqual(t, doc.Primary.Identities[0].Weight, doc.Primary.Identities[0].RawWeight, "the elected primary was quantized")
	var ids []handoffassign.Identity
	for _, x := range doc.Native.Identities {
		var staking [32]byte
		new(big.Int).SetUint64(x.ID).FillBytes(staking[24:])
		ids = append(ids, handoffassign.Identity{StakingID: staking[:], Generation: x.Generation, RootNodeID: x.RootNodeID, RootKey: unhex(t, x.RootKey),
			EVMNodeID: x.EVMNodeID, EVMKey: unhex(t, x.EVMKey), Weight: x.Weight, RawWeight: x.RawWeight, OperatorPayee: unhex(t, x.OperatorPayee),
			ExposureDigest: unhex(t, x.ExposureDigest)})
	}
	exposure, err := evmassign.AssignmentExposureDigest(handoffassign.Deployment{NetworkWord: h32(t, doc.Deployment.NetworkWord),
		ChainID: vrword.U64(doc.Deployment.ChainID), Custody: nativeRegistryAddress}, nativeID, ids)
	require.NoError(t, err)
	require.Equal(t, hx(exposure[:]), doc.Closure.ExposureDigest, "the closure's exposure digest is the fold over the native output's q")
}
