package vrschedule

import (
	"crypto/sha256"
	"encoding/json"
	"path/filepath"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/epoch/format"
	rootregistry "github.com/unicitynetwork/bft-core/core/epoch/rules/registry"
	epochtrust "github.com/unicitynetwork/bft-core/core/epoch/trust"
	"github.com/unicitynetwork/bft-core/core/handoff/assignment"
	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	"github.com/unicitynetwork/bft-core/internal/testutils/registryvectors"
	"github.com/unicitynetwork/bft-core/internal/testutils/vrhandofffix"
	"github.com/unicitynetwork/bft-go-base/types"
)

// contractTiming is the change payload of the vectors shared with the contracts, and its values.
func contractTiming(t *testing.T) ([]byte, certification.Pace) {
	t.Helper()
	for _, v := range registryvectors.Read(t, filepath.Join("../../../testvectors/validator-registry", "encoding.json"), "change.payload") {
		if v.Name != "SetParameters" {
			continue
		}
		var want struct {
			Payload string `json:"payload"`
		}
		require.NoError(t, json.Unmarshal(v.Expect, &want))
		payload, err := hexutil.Decode(want.Payload)
		require.NoError(t, err)
		record, err := rootregistry.TimingRecord(payload)
		require.NoError(t, err)
		return payload, record
	}
	t.Fatal("no vector for the timing record")
	return nil, certification.Pace{}
}

// timingExecutor is a network with the EVM block interval given, whose registry published a timing result with the payload for members.
func timingExecutor(t *testing.T, interval string, payload []byte, members func(*vrhandofffix.Fixture) []assignment.Identity) *registryExecutorFixture {
	t.Helper()
	return newRegistryExecutorFixtureWith(t, nil, q3format.Q3ConfigDerived, func(f *vrhandofffix.Fixture) {
		f.RC.Installed.T2Timeout = 18 * time.Second
		f.RC.Installed.PartitionParams[certification.RootRoundLengthParam] = "800ms"
		f.RC.Installed.PartitionParams[certification.MinCertifiedBlockIntervalParam] = interval
		digest, err := assignment.IdentitiesDigest(f.K)
		require.NoError(t, err)
		f.RC.Lifecycle.IncumbentAssignment, err = assignment.AssignmentHash(f.RC.Installed, digest)
		require.NoError(t, err)
		f.J = members(f)
		f.Out = f.Output(f.J, []rootregistry.RegistryChange{{ID: 4, Kind: uint64(rootregistry.KindSetParameters), Payload: payload}})
		f.Src.OutputCommit = append([]byte(nil), f.Out.State.Output.OutputCommit[:]...)
	})
}

func sameMembers(f *vrhandofffix.Fixture) []assignment.Identity {
	return append([]assignment.Identity(nil), f.K...)
}

// A timing result with the payload that the contracts encode goes through the plan of a leader, the proof of the registry's state and the root
// executor. The roots derive the verdict themselves from the values of the genesis configuration.
func TestTimingResultThroughTheRootExecutor(t *testing.T) {
	payload, record := contractTiming(t)
	for _, tc := range []struct {
		name, interval string
		staged         bool
	}{
		{"a permitted step", "8s", true},
		{"too large a step", "3s", false}, // to 10 s, more than three times as long
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := timingExecutor(t, tc.interval, payload, sameMembers)
			genesis, err := storage.PaceAt(f.Orchestration, f.parent.ShardState.Control)
			require.NoError(t, err)
			require.NoError(t, genesis.Check())

			plan, witness := f.planned(t)
			step := f.step(t, plan, f.parent, 11, witness)
			require.Len(t, step.Records, 2, step.Reason)
			h := f.add(t, vrhandofffix.Child(f.parent, 1_010, step.Records))
			require.Equal(t, "committed", h.ShardState.Control.Phase)

			s := rootStateOf(t, h)
			if !tc.staged {
				require.NotZero(t, s.StagedBitmap, "the registry learns the verdict from the record of the Boundary")
				require.Nil(t, s.StagedTiming)
				require.Nil(t, s.Timing)
				return
			}
			require.Zero(t, s.StagedBitmap)
			require.Equal(t, record, *s.StagedTiming)
			require.Equal(t, genesis, *s.Timing, "the old values hold until the acknowledgement")
			pace, ok := f.store.TimingAfter(h.GetRound())
			require.True(t, ok)
			require.Equal(t, genesis, pace)
			f.add(t, vrhandofffix.Child(h, 1_010, nil))

			// the epoch that the installed result starts is known as one that changes nothing about the committee
			candidate := plan.Certificate.Assembly.Candidate
			c, err := assignment.DecodeCommittedCandidate(candidate)
			require.NoError(t, err)
			var succ types.PartitionDescriptionRecord
			require.NoError(t, types.Cbor.Unmarshal(c.Assignment, &succ))
			conf, err := epochtrust.Activate(&succ, 40)
			require.NoError(t, err)
			digest := sha256.Sum256(candidate)
			provenance, err := assignment.Provenance{RecordID: make([]byte, 32), CandidateDigest: digest[:], RootEpoch: 2, Kind: c.Kind, Preimage: candidate}.Bytes()
			require.NoError(t, err)
			require.NoError(t, f.Orchestration.InstallDerivedShardConfig(conf, provenance))
			for epoch, want := range map[uint64]bool{0: false, 1: true} {
				got, err := f.Orchestration.ParameterEpoch(conf.PartitionID, conf.ShardID, epoch)
				require.NoError(t, err)
				require.Equal(t, want, got, "epoch %d", epoch)
			}
			_, err = f.Orchestration.ParameterEpoch(conf.PartitionID, conf.ShardID, 2)
			require.Error(t, err)
		})
	}
}

// A timing result elects nobody. With another member the roots derive no handoff from it.
func TestTimingResultWithAnotherMemberIsRefused(t *testing.T) {
	payload, _ := contractTiming(t)
	f := timingExecutor(t, "8s", payload, func(f *vrhandofffix.Fixture) []assignment.Identity { return f.J })
	q, on, err := f.store.VRQueryAt(f.parent)
	require.NoError(t, err)
	require.True(t, on)
	_, ok, err := f.intents.Derive(q)
	require.NoError(t, err)
	require.False(t, ok)
}
