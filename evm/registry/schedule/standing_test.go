package vrschedule

import (
	"bytes"
	"crypto"
	"crypto/sha256"
	"maps"
	"slices"
	"testing"

	"github.com/stretchr/testify/require"
	vrword "github.com/unicitynetwork/bft-core/core/encoding/word"
	"github.com/unicitynetwork/bft-core/core/epoch/format"
	epochtrust "github.com/unicitynetwork/bft-core/core/epoch/trust"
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
	t.Run("ordinary", func(t *testing.T) { testStandingPrepare(t, false, ackedGenesis, false) })
	t.Run("native with reserved custody", func(t *testing.T) { testStandingPrepare(t, true, ackedGenesis, false) })
}

// A native repair whose acknowledged predecessor is not the genesis assignment: custody's session incumbent is the assignment custody last
// acknowledged, and every root must name the same word from the committed provenance of the acknowledged shard epoch, whatever its kind.
// The controls seed custody with the other projection (the result-keyed ID for a recovery, the assignment hash for a primary): every root
// refuses that Prepare, so the comparison is live and keyed by kind.
func TestStandingNativeRepairAfterANonGenesisAssignment(t *testing.T) {
	t.Run("after a recovery assignment", func(t *testing.T) { testStandingPrepare(t, true, ackedRecovery, false) })
	t.Run("after a standing primary", func(t *testing.T) { testStandingPrepare(t, true, ackedStandingPrimary, false) })
	t.Run("after a recovery assignment, custody keyed by result", func(t *testing.T) { testStandingPrepare(t, true, ackedRecovery, true) })
	t.Run("after a standing primary, custody keyed by hash", func(t *testing.T) { testStandingPrepare(t, true, ackedStandingPrimary, true) })
}

type ackedKind int

const (
	ackedGenesis ackedKind = iota
	ackedRecovery
	ackedStandingPrimary
)

// acknowledgedHandoff is a committed handoff of the incumbent committee K that installed shard epoch 1 and was acknowledged, with the
// assignment ID custody's ordered record path stored as lastAckedAssignment for it: the Ack of a primary session advances custody to the
// session's PrimaryAssignmentID(result); the RecoveryAck carries the root's ackVR projection, the candidate's AssignmentID. other is the
// projection of the other kind.
func acknowledgedHandoff(t *testing.T, f *vrhandofffix.Fixture, kind ackedKind) (_ *vrhandofffix.AcknowledgedHandoff, custody, other vrword.Word) {
	conf := *f.RC.Installed
	conf.PartitionParams = maps.Clone(conf.PartitionParams)
	conf.PartitionParams[epochtrust.CouplingParam] = "true"
	conf.Epoch, conf.EpochStart = 1, 5
	succ := conf
	succ.EpochStart = 0
	raw, err := types.Cbor.Marshal(&succ)
	require.NoError(t, err)
	var roots []epochtrust.RootMember
	var bindings []epochtrust.Binding
	for _, k := range f.K {
		roots = append(roots, epochtrust.RootMember{NodeID: k.RootNodeID, Key: k.RootKey, Weight: k.Weight})
		bindings = append(bindings, epochtrust.Binding{RootNodeID: k.RootNodeID, EVMNodeID: k.EVMNodeID})
	}
	previous := vrword.Keccak([]byte("previous result"))
	c := assignment.Candidate{Version: assignment.CandidateVersion, Network: vrhandofffix.Network, Predecessor: bytes.Repeat([]byte{0x21}, 32),
		RootMembers: roots, Assignment: raw, Bindings: bindings, Identities: slices.Clone(f.K),
		Authorization: &assignment.Authorization{Network: vrhandofffix.Network, ResultID: previous[:], K: slices.Clone(f.K)}}
	var preimage []byte
	switch kind {
	case ackedRecovery:
		c.Kind, c.ReplacedAssignment = assignment.KindRecovery, bytes.Repeat([]byte{0x7e}, 32)
		preimage, err = c.Encode()
		require.NoError(t, err)
		custody, err = c.AssignmentID()
		require.NoError(t, err)
		other = possign.PrimaryAssignmentID(previous)
	case ackedStandingPrimary:
		c.Kind = assignment.KindPrimary
		refs := make([]assignment.StandingReference, len(c.Identities))
		for i := range refs {
			refs[i] = assignment.StandingReference{Version: 1, Digest: vrword.Keccak([]byte("offer"), []byte{byte(i)})}
		}
		preimage, err = assignment.StandingCandidate{Candidate: c, SourceRef: previous[:], References: refs}.Encode()
		require.NoError(t, err)
		custody = possign.PrimaryAssignmentID(previous)
		other, err = c.AssignmentID()
		require.NoError(t, err)
	default:
		t.Fatalf("no acknowledged handoff of kind %d", kind)
	}
	decoded, err := assignment.DecodeCommittedCandidate(preimage)
	require.NoError(t, err)
	require.Equal(t, c.Kind, decoded.Kind)
	require.NotEqual(t, custody, other)
	return &vrhandofffix.AcknowledgedHandoff{Conf: &conf, Preimage: preimage}, custody, other
}

func testStandingPrepare(t *testing.T, native bool, acked ackedKind, mismatch bool) {
	tuple := q3format.Q3ConfigCheckpointConsent
	var custodyIncumbent *vrword.Word
	f := newRegistryExecutorFixtureWith(t, nil, tuple, func(f *vrhandofffix.Fixture) {
		if acked == ackedGenesis {
			return
		}
		var w, other vrword.Word
		f.Acknowledged, w, other = acknowledgedHandoff(t, f, acked)
		if mismatch {
			w = other
		}
		custodyIncumbent = &w
	})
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
		var incumbent vrword.Word
		if custodyIncumbent != nil {
			incumbent = *custodyIncumbent
		} else {
			// the genesis assignment, which custody's genesis acknowledges under the root's assignment hash
			_, incumbent, err = f.Orchestration.AcknowledgedIdentities(f.RC.Installed.PartitionID, f.RC.Installed.ShardID, 0)
			require.NoError(t, err)
		}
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
	step, err := LeaderRecords(plan, f.parent, 11, f.shard, witness, f.store.PrepareFreezeWindow, crypto.SHA256)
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
	if mismatch {
		err = f.store.TrialExecute(vrhandofffix.Child(f.parent, 1_010, step.Records), nil)
		require.ErrorIs(t, err, storage.ErrPrepareSuccessor)
		require.ErrorContains(t, err, "native reservation names a different acknowledged custody assignment")
		return
	}
	if acked == ackedGenesis && !native {
		// the checkpoint profile: a Prepare whose EVM input record no descriptor could name is refused before anything is frozen
		evm := f.parent.ShardState.States[f.shard]
		round := evm.IR.RoundNumber
		evm.IR.RoundNumber = 0
		err = f.store.TrialExecute(vrhandofffix.Child(f.parent, 1_010, step.Records), nil)
		evm.IR.RoundNumber = round
		require.ErrorIs(t, err, storage.ErrCheckpointState)
	}
	prepared := f.add(t, vrhandofffix.Child(f.parent, 1_010, step.Records))
	step, err = LeaderRecords(plan, prepared, 12, f.shard, witness, f.store.PrepareFreezeWindow, crypto.SHA256)
	require.NoError(t, err)
	require.Equal(t, "freeze", step.Kind)
	endorsed := f.add(t, vrhandofffix.Child(prepared, 1_020, step.Records))
	require.Equal(t, "endorsed", endorsed.ShardState.Control.Phase)
	if acked != ackedGenesis {
		// The custody comparison runs at the Prepare and the Freeze. The commit's successor request authority needs the verified activation
		// history of epoch 1, which this fixture installs as configuration and provenance only.
		return
	}
	step, err = LeaderRecords(plan, endorsed, 13, f.shard, witness, f.store.PrepareFreezeWindow, crypto.SHA256)
	require.NoError(t, err)
	require.Equal(t, "commit", step.Kind)
	installed := f.add(t, vrhandofffix.Child(endorsed, 1_030, step.Records))
	require.Equal(t, "committed", installed.ShardState.Control.Phase)
	// H of a handoff with a silent elected successor: its state names the checkpoint of the frozen EVM block
	state, err := f.store.HandoffState(installed.GetRound(), installed.RootHash)
	require.NoError(t, err)
	require.NoError(t, state.Check())
	require.Equal(t, []byte(f.Src.EVMBlockHash), []byte(state.IR.BlockHash))
	require.Equal(t, []byte(installed.RootHash), state.Root)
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
