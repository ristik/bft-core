package vradmit

import (
	"slices"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/epoch/format"
	epochrules "github.com/unicitynetwork/bft-core/core/epoch/rules"
	rulesupport "github.com/unicitynetwork/bft-core/core/epoch/rules/support"
	assignment "github.com/unicitynetwork/bft-core/core/handoff/assignment"
	handoffview "github.com/unicitynetwork/bft-core/core/handoff/view"
	"github.com/unicitynetwork/bft-core/core/quorumweight"
	possign "github.com/unicitynetwork/bft-core/core/signingauthority/possession"
	"github.com/unicitynetwork/bft-core/evm/registry/schema"
	"github.com/unicitynetwork/bft-core/internal/testutils/nodeid"
	"github.com/unicitynetwork/bft-go-base/types"
)

func testReadinessRoster(w *world) q3format.ReadinessRoster {
	shard := q3format.ReadinessShard{ID: types.PartitionShardID{PartitionID: fxEVMPartition}, Policy: quorumweight.PolicyUnit}
	for _, m := range w.j {
		shard.Bindings = append(shard.Bindings, q3format.ReadinessBinding{
			RootID: m.RootNodeID, Validator: &types.NodeInfo{NodeID: m.EVMNodeID, SigKey: m.EVMKey, Stake: 1},
		})
	}
	return q3format.ReadinessRoster{Shards: []q3format.ReadinessShard{shard}}
}

func TestRegistryAdmissionVerifiesAnOrderedQuorumSubset(t *testing.T) {
	w := newWorld(t)
	a := w.admission()
	all := a.Certificate.Certificate.Readiness
	partial := []handoffview.Readiness{all[0], all[2], all[3]}
	a.Certificate.Certificate.Readiness = partial
	_, err := VerifyRegistryOutput(a)
	require.ErrorIs(t, err, ErrCertificate, "legacy admission still requires all successors")

	roster := testReadinessRoster(w)
	a.Certificate.Roster = &roster
	a.Certificate.CommittedView = 1
	verified, err := VerifyRegistryOutput(a)
	require.NoError(t, err, "an independently verified certificate for an earlier committed view is valid")
	wantSigners := []string{nodeid.Named("r1"), nodeid.Named("r3"), nodeid.Named("r5")}
	slices.Sort(wantSigners)
	require.Equal(t, wantSigners, verified.Readiness.Weight.Signers)
	require.Len(t, verified.Readiness.Receipts, 3)
	require.Equal(t, q3format.ReadinessWeight{Signed: 3, Total: 4, Threshold: 3}, verified.Readiness.Weight.Root)

	a.Certificate.Certificate.Readiness = partial[:2]
	_, err = VerifyRegistryOutput(a)
	require.ErrorIs(t, err, q3format.ErrReadinessQuorum)
	a.Certificate.Certificate.Readiness = []handoffview.Readiness{partial[0], partial[2], partial[1]}
	_, err = VerifyRegistryOutput(a)
	require.ErrorIs(t, err, ErrCertificateShape)
	a.Certificate.Certificate.Readiness = []handoffview.Readiness{partial[0], partial[1], partial[1], partial[2]}
	_, err = VerifyRegistryOutput(a)
	require.ErrorIs(t, err, ErrCertificateShape)
	a.Certificate.Certificate.Readiness = slices.Clone(all)
	a.Certificate.Certificate.Readiness[3].EnvelopeSig = all[2].EnvelopeSig
	_, err = VerifyRegistryOutput(a)
	require.ErrorIs(t, err, ErrCertificateShape, "a bad surplus envelope is refused")
	a.Certificate.Certificate.Readiness = slices.Clone(partial)
	a.Certificate.Certificate.Readiness[2] = w.certificate(1, nil).Readiness[3]
	_, err = VerifyRegistryOutput(a)
	require.ErrorIs(t, err, rulesupport.ErrHandoff, "a valid share of another view is not merged")
}

func TestQuorumRuleSupportCoversTheSameSignersAndEachDueRule(t *testing.T) {
	w := newWorld(t)
	a := epochrules.Activation{RuleID: vrschema.RuleID("quorum-a"), RootEpoch: 3, State: epochrules.ActActive, ChangeID: 1}
	b := epochrules.Activation{RuleID: vrschema.RuleID("quorum-b"), RootEpoch: 3, State: epochrules.ActLatched, ChangeID: 2}
	in := supportCase(t, w, a, w.k, w.k[:3])
	in.Schedule = append(in.Schedule, b)

	included := []assignment.Identity{w.j[0], w.j[2], w.j[3]}
	for _, m := range included {
		var err error
		in.Table, err = in.Table.Add(w.commitment(m, b.RuleID))
		require.NoError(t, err, "the latched rule can use the included member's committed binding")
	}
	cs := map[uint64][]rulesupport.SupportCommitment{}
	for _, m := range included {
		id, _ := possign.CustodyID(m.StakingID)
		cs[id] = []rulesupport.SupportCommitment{w.commitment(m, a.RuleID)}
	}
	cert := w.certificate(0, cs)
	in.Included, in.Assembly, in.BodyID = included, &cert.Assembly, w.q3.Identity()
	in.Readiness = []handoffview.Readiness{cert.Readiness[0], cert.Readiness[2], cert.Readiness[3]}
	require.NoError(t, VerifyRuleSupport(in))

	missing := in
	missing.Readiness = slices.Clone(in.Readiness)
	missing.Readiness[2] = w.certificate(0, nil).Readiness[3]
	require.ErrorIs(t, VerifyRuleSupport(missing), ErrSupportWait, "every included signer must cover each due unlatched rule")
	wrong := in
	wrong.Readiness = slices.Clone(in.Readiness)
	wrong.Readiness[1] = cert.Readiness[1]
	require.ErrorIs(t, VerifyRuleSupport(wrong), rulesupport.ErrSupport, "the envelope cannot cover another included signer")
	short := in
	short.Evidence.Refs = nil // K now has only the two overlapping included signers.
	require.ErrorIs(t, VerifyRuleSupport(short), ErrSupportWait, "J's quorum does not supply K's separate threshold")
}
