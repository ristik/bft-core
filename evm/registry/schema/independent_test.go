package vrschema

import (
	"testing"

	"github.com/stretchr/testify/require"
	vrword "github.com/unicitynetwork/bft-core/core/encoding/word"
	backoff "github.com/unicitynetwork/bft-core/core/epoch/rules/backoff"
	rootregistry "github.com/unicitynetwork/bft-core/core/epoch/rules/registry"
	assignment "github.com/unicitynetwork/bft-core/core/handoff/assignment"
	"github.com/unicitynetwork/bft-go-base/types"
)

// Hand-written expectations for the boundaries the VT-16 reviews named; none is computed by the generator.

func TestCandidateListsAreArraysAndNullIsRefused(t *testing.T) {
	c := rootregistry.CandidateV6{Version: 6, Kind: assignment.KindPrimary, Predecessor: wb("p"), SourceRef: wb("r")}
	enc, err := c.Encode()
	require.NoError(t, err)
	var g []any
	require.NoError(t, types.Cbor.Unmarshal(enc, &g))
	f := g[1].([]any)
	for _, i := range []int{5, 9, 11, 12, 17} { // RootMembers, PoPs, Bindings, Identities, RegistryChanges
		require.Equal(t, []any{}, f[i], "field %d", i)
	}
	require.Nil(t, f[15]) // Changes is null
	null, err := types.Cbor.Marshal([]any{rootregistry.CandidateDomain, c})
	require.NoError(t, err)
	require.NotEqual(t, enc, null)
	_, err = rootregistry.DecodeCandidateV6(null)
	require.ErrorIs(t, err, vrword.ErrCanonical)
}

func TestInvalidateReasonZeroIsANoOpEverywhere(t *testing.T) {
	m := NewVRModel(fxModule)
	r := w("r")
	changed, err := m.Invalidate(r, fxModule, 0) // unknown id
	require.NoError(t, err)
	require.False(t, changed)
	require.NoError(t, m.Reserve(r, fxModule, false, nil, 0, MinEpochGap))
	changed, err = m.Invalidate(r, fxModule, 0)
	require.NoError(t, err)
	require.False(t, changed)
	require.Equal(t, OutReserved, m.Outputs[r].State)
	_, err = m.Invalidate(r, fxOther, 0)
	require.ErrorIs(t, err, ErrNotSource)
}

func TestPDRPartitionBytes(t *testing.T) {
	p, err := rootregistry.PDRPartition([]byte{0xd9, 0x98, 0x60, 0x83, 0x01, 0x03, 0x1a, 0x00, 0x01, 0x11, 0x70})
	require.NoError(t, err)
	require.Equal(t, uint32(70000), p)
	for _, bad := range [][]byte{{0x83, 1, 3, 9}, {0xd9, 0x98, 0x61, 0x83, 1, 3, 9}, {0xd9, 0x98, 0x60, 0x82, 1, 3}, {0xd9, 0x98, 0x60, 0x83, 1, 3, 0x19, 0, 9},
		{0xd9, 0x98, 0x60, 0x83, 1, 3, 0x1b, 0, 0, 0, 1, 0, 0, 0, 0}} {
		_, err := rootregistry.PDRPartition(bad)
		require.ErrorIs(t, err, rootregistry.ErrScope, "%x", bad)
	}
}

func TestProofPredicateIgnoresTheBuild(t *testing.T) {
	require.NoError(t, rootregistry.ProofConfigValid(map[string]string{"proof_type": "aggregator_zk_v1"})) // needs an FFI build to verify, still valid
	require.ErrorIs(t, rootregistry.ProofConfigValid(map[string]string{"proof_type": "risc0"}), rootregistry.ErrProofType)
	require.ErrorIs(t, rootregistry.ProofConfigValid(map[string]string{"proof_type": "sp1", "vkey_path": "/k", "chain_id": "-1"}), rootregistry.ErrProofChainID)
}

func TestRootNeverRestartsAtZero(t *testing.T) {
	rm := NewRootModel(1)
	rm.Control = backoff.ControlState{Kind: backoff.CtlAborted, Attempt: ^uint64(0)}
	require.ErrorIs(t, rm.Prepare(w("R"), 1), backoff.ErrHandoffApproval)
	require.Equal(t, ^uint64(0), rm.Control.Attempt)
	rm.Control = backoff.ControlState{Kind: backoff.CtlPrepared, Attempt: 7, OrderedRound: ^uint64(0) - 20}
	require.False(t, rm.Quiet(^uint64(0)-10))
	require.False(t, rm.Quiet(^uint64(0)))
}

func TestScopedSingletonsDefer(t *testing.T) {
	s1 := mustChange(rootregistry.KindScheduleActivation, RuleID("r"), w("1"), uint64(20), uint64(0), "")
	s2 := mustChange(rootregistry.KindScheduleActivation, RuleID("r"), w("2"), uint64(30), uint64(0), "")
	a, _ := rootregistry.ChangeScope(rootregistry.KindScheduleActivation, s1)
	b, _ := rootregistry.ChangeScope(rootregistry.KindScheduleActivation, s2)
	require.Equal(t, a, b)
	bound, deferred := SelectBinding([]BindCandidate{{ID: 1, Kind: rootregistry.KindScheduleActivation, Scope: a}, {ID: 2, Kind: rootregistry.KindScheduleActivation, Scope: b}})
	require.Equal(t, []uint64{1}, bound)
	require.Equal(t, []uint64{2}, deferred)
	require.Error(t, rootregistry.CheckRegistryChanges([]rootregistry.RegistryChange{{ID: 1, Kind: 9, Payload: s1}, {ID: 2, Kind: 9, Payload: s2}}))
}

// sol round 2: embedded encodings are judged before the scope, in both orders.
func TestMalformedEmbeddingsClaimNoScope(t *testing.T) {
	agg := fxPDR(7, 3, 2, 0, 3)
	in := rootregistry.FoldInput{Network: fxRootNetwork, SuccessorRootEpoch: 6, PartitionCeiling: rootregistry.PartitionCeiling,
		Installed: map[rootregistry.ShardKey]*types.PartitionDescriptionRecord{{Partition: 7, Shard: string(agg.ShardID.Bytes())}: agg}}
	good := fxPDR(7, 3, 3, 0, 3)
	good.Validators = agg.Validators
	good.T2Timeout += 500_000_000
	valid := rootregistry.RegistryChange{Kind: 8, Payload: mustChange(rootregistry.KindUpdatePartition, uint64(7), agg.ShardID.Bytes(), pdrHash(agg), mustCBOR(good))}
	bad := rootregistry.RegistryChange{Kind: 8, Payload: mustChange(rootregistry.KindUpdatePartition, uint64(7), agg.ShardID.Bytes(), pdrHash(agg), []byte{0x80})}
	addPDR := fxPDR(9, 3, 0, 20, 2)
	addOK := func(id uint64) rootregistry.RegistryChange {
		return rootregistry.RegistryChange{Kind: 7, Payload: mustChange(rootregistry.KindAddPartition, mustCBOR(addPDR), fxChangePoPs(id, addPDR, 20))}
	}
	addBad := rootregistry.RegistryChange{Kind: 7, Payload: mustChange(rootregistry.KindAddPartition, mustCBOR(addPDR), []byte{0x83, 1, 2, 3})}
	for _, c := range []struct {
		a, b rootregistry.RegistryChange
		want []uint8
	}{
		{bad, valid, []uint8{rootregistry.VerdictMalformed, rootregistry.VerdictAccepted}},
		{valid, bad, []uint8{rootregistry.VerdictAccepted, rootregistry.VerdictMalformed}},
		{addBad, addOK(3), []uint8{rootregistry.VerdictMalformed, rootregistry.VerdictAccepted}},
		{addOK(2), addBad, []uint8{rootregistry.VerdictAccepted, rootregistry.VerdictMalformed}},
	} {
		c.a.ID, c.b.ID = 2, 3
		got, err := FoldVerdicts(in, []rootregistry.RegistryChange{c.a, c.b})
		require.NoError(t, err)
		require.Equal(t, c.want, got)
	}
}

// astra round 2: a null change-PoP list is Malformed; an empty array with validators required is BadPoP; chain_id is canonical decimal.
func TestNullPoPsAndChainIDGrammar(t *testing.T) {
	in := rootregistry.FoldInput{Network: fxRootNetwork, SuccessorRootEpoch: 6, PartitionCeiling: rootregistry.PartitionCeiling}
	pdr := mustCBOR(fxPDR(9, 3, 0, 20, 2))
	got, err := FoldVerdicts(in, []rootregistry.RegistryChange{{ID: 2, Kind: 7, Payload: mustChange(rootregistry.KindAddPartition, pdr, []byte{0xf6})}})
	require.NoError(t, err)
	require.Equal(t, []uint8{rootregistry.VerdictMalformed}, got)
	got, err = FoldVerdicts(in, []rootregistry.RegistryChange{{ID: 2, Kind: 7, Payload: mustChange(rootregistry.KindAddPartition, pdr, []byte{0x80})}})
	require.NoError(t, err)
	require.Equal(t, []uint8{rootregistry.VerdictBadPoP}, got)
	for _, ok := range []string{"0", "3", "31337", "18446744073709551615"} {
		require.NoError(t, rootregistry.ProofConfigValid(map[string]string{"proof_type": "light_client", "chain_id": ok}), ok)
	}
	for _, bad := range []string{"00", "03", "00018446744073709551615", "+3", "-3", " 3", "3 ", "3_000", "0x3", "18446744073709551616", ""} {
		require.ErrorIs(t, rootregistry.ProofConfigValid(map[string]string{"proof_type": "light_client", "chain_id": bad}), rootregistry.ErrProofChainID, bad)
	}
}

// VT-02 review: a fully funded failing onGovernance rejects the action and faults the module; BudgetShort changes nothing.
func TestGovernanceStepOutcomeClasses(t *testing.T) {
	m := NewVRModel(fxModule)
	q := func() uint64 {
		id, _ := m.Queue(rootregistry.KindModuleAction, 64)
		m.Progress += DelayRounds
		m.UCTime += DelaySeconds
		return id
	}
	short := q()
	require.ErrorIs(t, m.Execute(short, fxModule, StepBudgetShort), ErrBudgetShort)
	require.Equal(t, ChQueued, m.Changes[short].State)
	require.Equal(t, HealthHealthy, m.Health)
	failed := q()
	require.NoError(t, m.Execute(failed, fxModule, StepFault))
	require.Equal(t, ChRejected, m.Changes[failed].State)
	require.Equal(t, RejectActionFailed, m.Changes[failed].RejectReason)
	require.Equal(t, HealthFaulted, m.Health)
	other := q()
	require.NoError(t, m.Execute(other, fxOther, StepOK))
	require.Equal(t, RejectNotActive, m.Changes[other].RejectReason)
	require.Equal(t, HealthFaulted, m.Health)
}
