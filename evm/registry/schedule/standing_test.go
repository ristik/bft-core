package vrschedule

import (
	"crypto"
	"crypto/sha256"
	"slices"
	"testing"

	"github.com/stretchr/testify/require"
	vrword "github.com/unicitynetwork/bft-core/core/encoding/word"
	"github.com/unicitynetwork/bft-core/core/epoch/format"
	assignment "github.com/unicitynetwork/bft-core/core/handoff/assignment"
	handoffview "github.com/unicitynetwork/bft-core/core/handoff/view"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	possign "github.com/unicitynetwork/bft-core/core/signingauthority/possession"
	evmstate "github.com/unicitynetwork/bft-core/evm/pos/state"
	"github.com/unicitynetwork/bft-core/evm/pos/state/evmstatetest"
	vradmit "github.com/unicitynetwork/bft-core/evm/registry/admit"
	"github.com/unicitynetwork/bft-core/evm/registry/handoff"
	vrschema "github.com/unicitynetwork/bft-core/evm/registry/schema"
	vrstate "github.com/unicitynetwork/bft-core/evm/registry/state"
	"github.com/unicitynetwork/bft-core/internal/testutils/vrhandofffix"
	"github.com/unicitynetwork/bft-go-base/types"
)

func TestStandingRegistryPreparesAndFreezesWithASilentSuccessor(t *testing.T) {
	t.Run("ordinary", func(t *testing.T) { testStandingPrepare(t, false) })
	t.Run("native with reserved custody", func(t *testing.T) { testStandingPrepare(t, true) })
}

func testStandingPrepare(t *testing.T, native bool) {
	f := newRegistryExecutorFixtureOf(t, nil, q3format.Q3ConfigDerived)
	f.Dep.StandingConsent = true
	f.RC.Deployment = f.Dep
	f.intents.Deployment = f.Dep
	if native {
		f.J = slices.Clone(f.K)
		f.Out = f.Output(f.J, f.Out.Changes)
		o := &f.Out.State.Output
		o.Native, o.ModuleTag, o.SourceModule = true, vrschema.RegistryNative, [20]byte{}
		o.SnapshotDigest, o.PolicyDigest = vrword.Word{}, vrword.Word{}
		o.OutputCommit = vrschema.OutputCommit(vrschema.OutputCommitInput{
			Network: f.Dep.NetworkWord, ChainID: f.Dep.ChainID, Registry: f.Dep.Registry, ResultID: f.R,
			Predecessor: o.Predecessor, Attempt: o.Attempt, ModuleTag: o.ModuleTag, Native: o.Native,
			MembersDigest: o.MembersDigest, KDigest: o.KDigest, ChangesDigest: o.ChangesDigest,
		})
		f.Src.OutputCommit = o.OutputCommit[:]
		source := f.Src
		source.CertRootRound = 5
		sources, err := NewSources("")
		require.NoError(t, err)
		_, err = sources.Record(SourceEntry{Source: source, CertUCTime: 950})
		require.NoError(t, err)
		f.intents.Sources = sources
	}
	members, err := vradmit.MembersOf(f.J)
	require.NoError(t, err)
	registry, seal := vrhandofffix.OutputContracts(t, f.pins, f.Out.State, 500)
	custody := evmstatetest.Contract{Addr: [20]byte{1}, CodeHash: vrword.Keccak([]byte("pinned custody"))}
	registry.Storage[vrschema.VRSlot(vrschema.SlotStandingCustody)] = vrword.AddrWord(custody.Addr)
	roster := vrword.Keccak([]byte("UNICITY_STANDING_ROSTER_V1"))
	for _, m := range members {
		version := uint64(1)
		id := vrword.U64(m.ID)
		offer := vrword.Keccak(id[:])
		registry.Storage[vrschema.OutputConsentSlot(f.R, m.ID)] = vrword.U64(version)
		registry.Storage[vrschema.StandingOfferSlot(m.ID, version, 0)] = m.BindingRef()
		registry.Storage[vrschema.StandingOfferSlot(m.ID, version, 1)] = offer
		registry.Storage[vrschema.StandingOfferSlot(m.ID, version, 2)] = vrword.U64(m.Generation)
		roster = vrword.Keccak(roster[:], id[:], offer[:])
	}
	registry.Storage[vrschema.StandingRosterSlot(f.R)] = roster
	if native {
		_, incumbent, err := f.Orchestration.AcknowledgedIdentities(f.RC.Installed.PartitionID, f.RC.Installed.ShardID, 0)
		require.NoError(t, err)
		active := [20]byte{3}
		registry.Storage[vrschema.VRSlot(vrschema.SlotActiveModule)] = vrword.AddrWord(active)
		h, err := (vrschema.Holder{Holder: custody.Addr, CodeHash: custody.CodeHash, Module: active}).Words()
		require.NoError(t, err)
		for i, w := range h {
			registry.Storage[vrschema.HolderSlot(0, uint64(i))] = w
		}
		custody.Storage = nativeCustodyWords(f.R, f.Out.State.Output.MembersDigest, incumbent, f.Out.State.Output.Attempt)
		f.world = evmstatetest.NewWorld(t, registry, seal, custody)
	} else {
		f.world = evmstatetest.NewWorld(t, registry, seal)
	}
	f.store, f.parent = f.Executor(f.world.Root(), nil)
	services := f.Services(f.pins, f.store)
	services.Registry.Intents = f.intents
	f.store.SetPosServices(services)
	raw, err := vrstate.BuildStandingOutputWitness(t.Context(), f.world, f.pins, f.R, members)
	require.NoError(t, err)
	f.Out.State, err = vrstate.VerifyStandingOutput(raw, f.world.Root(), f.pins, f.R, members)
	require.NoError(t, err)
	f.intents.Outputs.Put(f.world.Root(), &f.Out)
	d := f.derive(t, f.parent)
	f.BC = d.Body
	assembly := f.Assembly(d.Intent, d.Digest, 0, nil)
	c, err := assignment.DecodeStandingCandidate(assembly.Candidate)
	require.NoError(t, err)
	require.Len(t, c.References, len(f.J))
	body, err := vrhandoff.DeriveBody(d.Intent, d.RootEpoch, sha256.Sum256(assembly.Candidate), d.Body)
	require.NoError(t, err)
	_, ids := f.Incumbents()
	w := &world{Fixture: f.Fixture, in: d.Intent, d: d.Digest, ids: ids}
	readiness := w.readiness(assembly)
	delete(readiness, f.J[0].RootNodeID)
	cert, err := vrhandoff.CertificateSubset(assembly, f.J, readiness, body.Identity())
	require.NoError(t, err)
	incumbents, _ := f.Incumbents()
	plan, err := verifyPlan(d, incumbents, 0, cert, quorumRoster)
	require.NoError(t, err)
	witness := func(block, root [32]byte) ([]byte, error) {
		require.Equal(t, [32]byte(f.Src.EVMBlockHash), block)
		require.Equal(t, f.world.Root(), root)
		return raw, nil
	}
	step, err := LeaderRecords(plan, f.parent, 11, f.shard, witness, crypto.SHA256)
	require.NoError(t, err)
	require.Equal(t, "prepare", step.Kind)
	if native {
		var accounts evmstate.Witness
		require.NoError(t, types.Cbor.Unmarshal(raw, &accounts.Accounts))
		for i := range accounts.Accounts {
			if [20]byte(accounts.Accounts[i].Addr) == custody.Addr {
				accounts.Accounts = slices.Delete(accounts.Accounts, i, i+1)
				break
			}
		}
		require.Len(t, accounts.Accounts, 1)
		companion, err := handoffview.DecodeFreezeV5(step.Records[1])
		require.NoError(t, err)
		companion.Witness, err = accounts.Encode()
		require.NoError(t, err)
		missing, err := companion.Encode()
		require.NoError(t, err)
		err = f.store.TrialExecute(vrhandofffix.Child(f.parent, 1_010, [][]byte{step.Records[0], missing}), nil)
		require.ErrorIs(t, err, storage.ErrPrepareSuccessor)
		require.NoError(t, f.store.TrialExecute(vrhandofffix.Child(f.parent, 1_010, nil), nil), "ordinary certification can continue")
	}
	prepared := f.add(t, vrhandofffix.Child(f.parent, 1_010, step.Records))
	step, err = LeaderRecords(plan, prepared, 12, f.shard, witness, crypto.SHA256)
	require.NoError(t, err)
	require.Equal(t, "freeze", step.Kind)
	endorsed := f.add(t, vrhandofffix.Child(prepared, 1_020, step.Records))
	require.Equal(t, "endorsed", endorsed.ShardState.Control.Phase)
	step, err = LeaderRecords(plan, endorsed, 13, f.shard, witness, crypto.SHA256)
	require.NoError(t, err)
	require.Equal(t, "commit", step.Kind)
	installed := f.add(t, vrhandofffix.Child(endorsed, 1_030, step.Records))
	require.Equal(t, "committed", installed.ShardState.Control.Phase)
}

// These are the holder's storage openings, independently keyed as in Solidity.
func nativeCustodyWords(result, roster, incumbent vrword.Word, attempt uint64) map[[32]byte][32]byte {
	assignmentID := possign.PrimaryAssignmentID(result)
	namespace := vrword.Keccak([]byte("unicity.p85.native-reservation.v1"))
	sessions, assignments := vrword.U64(35), vrword.U64(32)
	session := vrword.Keccak(result[:], sessions[:])
	return map[[32]byte][32]byte{
		vrword.Keccak(result[:], namespace[:]):         vrword.Keccak(result[:], assignmentID[:], incumbent[:], roster[:]),
		session:                                        vrword.U64(1),
		vrschema.SlotAdd(session, 1):                   assignmentID,
		vrschema.SlotAdd(session, 3):                   vrword.U64(attempt),
		vrschema.SlotAdd(session, 4):                   incumbent,
		vrword.U64(14):                                 incumbent,
		vrword.Keccak(assignmentID[:], assignments[:]): vrword.U64(1),
	}
}
