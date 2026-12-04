package rootgenesis_test

import (
	"crypto"
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	vrword "github.com/unicitynetwork/bft-core/core/encoding/word"
	"github.com/unicitynetwork/bft-core/core/epoch/rules"
	"github.com/unicitynetwork/bft-core/core/epoch/rules/fence"
	rootregistry "github.com/unicitynetwork/bft-core/core/epoch/rules/registry"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	"github.com/unicitynetwork/bft-core/evm/bridge/receipts"
	"github.com/unicitynetwork/bft-core/evm/registry/admit"
	"github.com/unicitynetwork/bft-core/evm/registry/rootgenesis"
	"github.com/unicitynetwork/bft-core/evm/registry/schema"
)

func bridgePins() bridgereceipts.Pins {
	return bridgereceipts.Pins{ReleaseDigest: vrword.Word{0x55}, NotBeforeUcTime: 0, TableDigest: vrword.Word{0x66}}
}

func withBridge(p bridgereceipts.Pins) map[string]string {
	out := map[string]string{}
	for k, v := range vrPins {
		out[k] = v
	}
	for k, v := range p.Params() {
		out[k] = v
	}
	return out
}

// ristik/bft-core#1355: a generation that pins the bridge-receipt rule starts its root history with the latched epoch-1 entry, change id
// 1, identical to VR's activations[0]. The first genuine governance schedule then gets change id 2, commits after it and survives a second
// commit of the same staged entry exactly once.
func TestTheBridgeRuleIsLatchedInTheGenesisRootSchedule(t *testing.T) {
	p := bridgePins()
	orch := genesisOrchestration{read: vrGenesisConfs(withBridge(p), true, 4)}
	b, err := newVRGenesisBlock(orch, crypto.SHA256, storage.ProfileHandoff)
	require.NoError(t, err)
	st, err := rootregistry.DecodeRootState(b.ShardState.Control.VR)
	require.NoError(t, err)
	require.Equal(t, []rules.Activation{p.Activation()}, st.Schedule)
	require.NoError(t, p.CheckSchedule(st.Schedule))
	pins, err := rootgenesis.GenesisBridgeReceipts(orch)
	require.NoError(t, err)
	require.Equal(t, p, *pins)

	// the genesis root differs from the same VR genesis without the rule
	plain, err := newVRGenesisBlock(genesisOrchestration{read: vrGenesisConfs(vrPins, true, 4)}, crypto.SHA256, storage.ProfileHandoff)
	require.NoError(t, err)
	require.NotEqual(t, plain.RootHash, b.RootHash)

	// the first governance schedule (change id 2, another rule, a legal epoch) commits behind the genesis entry, exactly once
	payload, err := rootregistry.EncodeChange(rootregistry.KindScheduleActivation, vrschema.RuleID("noop-test-v1"), vrword.Word{0x11}, uint64(5), uint64(0), "noop")
	require.NoError(t, err)
	staged, err := vradmit.StageSchedule(st, []rootregistry.RegistryChange{{ID: 2, Kind: uint64(rootregistry.KindScheduleActivation), Payload: payload}},
		[]uint8{rootregistry.VerdictAccepted})
	require.NoError(t, err)
	committed, err := staged.CommitSchedule(2)
	require.NoError(t, err)
	again, err := committed.CommitSchedule(3)
	require.NoError(t, err)
	for _, s := range []rootregistry.RootState{committed, again} {
		require.Len(t, s.Schedule, 2)
		require.Equal(t, p.Activation(), s.Schedule[0])
		require.EqualValues(t, 2, s.Schedule[1].ChangeID)
		require.Equal(t, uint8(rules.ActActive), s.Schedule[1].State)
		require.NoError(t, p.CheckSchedule(s.Schedule))
	}
	latched, err := again.CommitSchedule(5)
	require.NoError(t, err)
	require.Equal(t, uint8(rules.ActLatched), latched.Schedule[1].State)
	require.Equal(t, p.Activation(), latched.Schedule[0])
}

func TestABridgeRulePinMustBeCompleteAndCoupled(t *testing.T) {
	partial := withBridge(bridgePins())
	delete(partial, bridgereceipts.ParamDigest)
	late := bridgePins()
	late.NotBeforeUcTime = ^uint64(0)
	for name, confs := range map[string]map[string]string{"partial": partial, "after the genesis UC time": withBridge(late)} {
		_, err := newVRGenesisBlock(genesisOrchestration{read: vrGenesisConfs(confs, true, 4)}, crypto.SHA256, storage.ProfileHandoff)
		require.ErrorIs(t, err, storage.ErrNetworkProfile, name)
	}
	_, err := rootgenesis.GenesisBridgeReceipts(genesisOrchestration{read: vrGenesisConfs(withBridge(bridgePins()), false, 4)})
	require.ErrorIs(t, err, storage.ErrNetworkProfile, "not coupled")
}

func TestBridgeGenesisRuleRejectsTheOtherVersion(t *testing.T) {
	current := bridgePins().Activation()
	v1 := current
	v1.RuleID = vrschema.RuleID("bridge-receipt-limit-v1")
	require.NoError(t, vrrules.Fence([]rules.Activation{current}, vrrules.Known(), 1))
	require.ErrorIs(t, vrrules.Fence([]rules.Activation{v1}, vrrules.Known(), 1), vrrules.ErrUpgradeRequired)
	require.ErrorIs(t, vrrules.Fence([]rules.Activation{current}, vrrules.Set{v1.RuleID: "bridge-receipt-limit-v1"}, 1),
		vrrules.ErrUpgradeRequired)
	require.ErrorIs(t, bridgePins().CheckSchedule([]rules.Activation{v1}), rules.ErrBridgeProfile)
}

// bft-core#1398 with #1355: a generation that opts into both rules starts its root history with the root-only expiry entry (change id 0)
// and then the bridge entry VR also holds (change id 1, VR's activations[0]). The bridge binding still finds its entry, on the root
// schedule and on VR's, and both sides count the same governance entries: VR starts at one (the bridge entry), the root at one after its
// genesis run, so the 64th entry VR records is the root's 64th governance entry too.
func TestBothGenesisRulesLeadTheRootScheduleInOrder(t *testing.T) {
	p := bridgePins()
	params := withBridge(p)
	params["genesis_freeze_commit_expiry_release_digest"] = "0x" + strings.Repeat("cd", 32)
	b, err := newVRGenesisBlock(genesisOrchestration{read: vrGenesisConfs(params, true, 4)}, crypto.SHA256, storage.ProfileHandoff)
	require.NoError(t, err)
	st, err := rootregistry.DecodeRootState(b.ShardState.Control.VR)
	require.NoError(t, err)
	require.Len(t, st.Schedule, 2)
	require.Equal(t, vrschema.RuleID(vrrules.FreezeCommitExpiryRule), st.Schedule[0].RuleID)
	require.Zero(t, st.Schedule[0].ChangeID)
	require.Equal(t, p.Activation(), st.Schedule[1])
	require.Equal(t, 1, rules.GenesisActivations(st.Schedule))
	require.NoError(t, p.CheckSchedule(st.Schedule), "the root schedule")
	require.NoError(t, p.CheckSchedule([]rules.Activation{p.Activation()}), "VR's activations[]")
	require.Error(t, p.CheckSchedule(st.Schedule[:1]), "a root history without the bridge entry")

	recorded := 1 // VR's activationCount: the bridge entry
	for id := uint64(2); recorded < rules.MaxActivations; id++ {
		payload, err := rootregistry.EncodeChange(rootregistry.KindScheduleActivation, vrschema.RuleID(fmt.Sprintf("rule-%d", id)), vrword.Word{0x11}, uint64(90), uint64(0), "r")
		require.NoError(t, err)
		staged, err := vradmit.StageSchedule(st, []rootregistry.RegistryChange{{ID: id, Kind: uint64(rootregistry.KindScheduleActivation), Payload: payload}},
			[]uint8{rootregistry.VerdictAccepted})
		require.NoError(t, err)
		st, err = staged.CommitSchedule(2)
		require.NoError(t, err)
		recorded++
		require.Len(t, st.Schedule, recorded+1, "entry %d: the root records what VR records", id)
	}
	require.NoError(t, rules.CheckRootSchedule(st.Schedule))
	require.NoError(t, p.CheckSchedule(st.Schedule))
	st.StagedSchedule = nil // committed: nothing staged any more
	raw, err := st.Encode()
	require.NoError(t, err)
	_, err = rootregistry.DecodeRootState(raw)
	require.NoError(t, err)
}
