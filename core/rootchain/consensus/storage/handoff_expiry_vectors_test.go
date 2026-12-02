package storage

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"

	"github.com/stretchr/testify/require"
	vrword "github.com/unicitynetwork/bft-core/core/encoding/word"
	"github.com/unicitynetwork/bft-core/core/epoch/rules"
	"github.com/unicitynetwork/bft-core/core/epoch/rules/fence"
	rootregistry "github.com/unicitynetwork/bft-core/core/epoch/rules/registry"
	rulesupport "github.com/unicitynetwork/bft-core/core/epoch/rules/support"
	handoffstate "github.com/unicitynetwork/bft-core/core/handoff/state"
	handoffview "github.com/unicitynetwork/bft-core/core/handoff/view"
	"github.com/unicitynetwork/bft-core/evm/registry/schema"
)

const handoffExpiryVectorsPath = "testdata/handoff-expiry-vectors.json"

// handoffExpiryVectors replays one opted-in attempt through the real record transition from fixed inputs: the Prepare selects the rule
// from the parent's committed VR schedule, the Freeze fixes the expiry, the expiry Abort and its Freeze-bound companion end the attempt,
// and the executor's two protected ordinary blocks count down. It pins the bytes every root must agree on for replay and checkpoints:
// the rule selection (N), the companion, the expiry round and the protected count, and the control digests that commit them.
func handoffExpiryVectors(t *testing.T) map[string]any {
	t.Helper()
	const network, epoch, p, f = 5, 1, 11, 12
	rep := func(b byte) []byte { return bytes.Repeat([]byte{b}, 32) }
	vr := rootregistry.GenesisRootState(1, 4)
	vr.Schedule = []rules.Activation{{RuleID: vrschema.RuleID(vrrules.FreezeCommitExpiryRule), ReleaseDigest: vrword.Word(rep(0xcd)),
		RootEpoch: 1, State: rules.ActLatched}}
	vrBytes, err := vr.Encode()
	require.NoError(t, err)
	idle := &handoffstate.ControlState{Network: network, Epoch: epoch, PredecessorBodyID: make([]byte, 32), Phase: "idle", VR: vrBytes}
	prepare := handoffstate.OrderedHandoffRecord{Network: network, Epoch: epoch, Kind: "prepare", OrderedRound: p, ActivationRound: p + 40,
		PredecessorBodyID: make([]byte, 32), NextBodyID: rep(0x02), FrozenID: make([]byte, 32), SuccessorTRHash: make([]byte, 32)}
	frozenParent := rep(0x05)
	auth := movingParentAuthority{parent: &frozenParent}
	prepared, err := applyHandoffRecord(idle, prepare.Bytes(), network, epoch, p, auth, nil)
	require.NoError(t, err)
	require.EqualValues(t, vrrules.FreezeCommitExpiryRounds, prepared.CommitDeadlineRounds)
	prepared.FrozenParent = frozenParent // bound by the executor at the Prepare's block
	freeze := prepare
	freeze.Kind, freeze.OrderedRound, freeze.FrozenID = "freeze", f, rep(0x03)
	endorsed, err := applyHandoffRecord(prepared, freeze.Bytes(), network, epoch, f, auth, []byte{0xa0})
	require.NoError(t, err)
	expiry := endorsed.CommitExpiryRound
	require.EqualValues(t, f+vrrules.FreezeCommitExpiryRounds+1, expiry)
	abort, companion, err := HandoffExpiryAbort(endorsed, expiry)
	require.NoError(t, err)
	aborted, err := applyHandoffRecord(endorsed, abort, network, epoch, expiry, auth, companion)
	require.NoError(t, err)
	control := func(c *handoffstate.ControlState) map[string]string {
		require.NoError(t, validateControl(c))
		return map[string]string{"cbor": hex.EncodeToString(c.Bytes()), "digest": hex.EncodeToString(c.Digest())}
	}
	controls := map[string]any{"prepared": control(prepared), "endorsed": control(endorsed), "aborted_protected_2": control(aborted)}
	for _, left := range []uint64{1, 0} {
		next := *aborted
		next.ProtectedBlocks = left
		controls[map[uint64]string{1: "aborted_protected_1", 0: "aborted_protected_0"}[left]] = control(&next)
	}
	return map[string]any{
		"version":          1,
		"rule_name":        vrrules.FreezeCommitExpiryRule,
		"rule_id":          hex.EncodeToString(func() []byte { id := vrschema.RuleID(vrrules.FreezeCommitExpiryRule); return id[:] }()),
		"deadline_rounds":  vrrules.FreezeCommitExpiryRounds,
		"protected_blocks": protectedHandoffBlocks,
		"freeze_round":     f,
		"expiry_round":     expiry,
		"prepare_record":   hex.EncodeToString(prepare.Bytes()),
		"freeze_record":    hex.EncodeToString(freeze.Bytes()),
		"freeze_record_id": hex.EncodeToString(freeze.ID()),
		"abort_record":     hex.EncodeToString(abort),
		"abort_record_id":  hex.EncodeToString(mustRecord(t, abort).ID()),
		"abort_companion":  hex.EncodeToString(companion),
		"controls":         controls,
		// the root-only bounds of the rule (bft-core#1398); the shared validator-registry vectors keep VR's figures unchanged
		"root_bounds": map[string]any{
			"max_genesis_activations":     rules.MaxGenesisActivations,
			"max_governance_activations":  rules.MaxActivations,
			"root_schedule_capacity":      rules.MaxActivations + rules.MaxGenesisActivations,
			"support_table_members":       rulesupport.SupportMembers,
			"support_table_rules":         rulesupport.SupportRules,
			"readiness_commitments":       rulesupport.SupportRules,
			"rule_support_per_control":    vrschema.MaxRuleSupportCommitments,
			"freeze_evidence_refs":        handoffview.MaxSupportRefs,
			"freeze_evidence_fresh":       handoffview.MaxSupportFresh,
			"prepare_activation_floor":    PrepareActivationFloorRounds,
			"prepare_freeze_lapse_rounds": PrepareFreezeLapseRounds,
		},
	}
}

func mustRecord(t *testing.T, raw []byte) handoffstate.OrderedHandoffRecord {
	t.Helper()
	r, err := decodeOrderedRecord(raw)
	require.NoError(t, err)
	return r
}

// TestHandoffExpiryVectorsMatchGolden: UPDATE_HANDOFF_EXPIRY_VECTORS=1 rewrites the golden file; review the diff, since every changed
// byte is a consensus change for opted-in chains.
func TestHandoffExpiryVectorsMatchGolden(t *testing.T) {
	got, err := json.MarshalIndent(handoffExpiryVectors(t), "", "  ")
	require.NoError(t, err)
	got = append(got, '\n')
	if os.Getenv("UPDATE_HANDOFF_EXPIRY_VECTORS") == "1" {
		require.NoError(t, os.WriteFile(handoffExpiryVectorsPath, got, 0o600))
	}
	want, err := os.ReadFile(handoffExpiryVectorsPath)
	require.NoError(t, err)
	require.JSONEq(t, string(want), string(got))
}
