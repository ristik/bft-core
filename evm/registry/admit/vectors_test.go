package vradmit

import (
	"encoding/json"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/stretchr/testify/require"
	vrword "github.com/unicitynetwork/bft-core/core/encoding/word"
	backoff "github.com/unicitynetwork/bft-core/core/epoch/rules/backoff"
	rootregistry "github.com/unicitynetwork/bft-core/core/epoch/rules/registry"
	handoffstate "github.com/unicitynetwork/bft-core/core/handoff/state"
	recordcodec "github.com/unicitynetwork/bft-core/core/rootrecords/recordcodec"
	"github.com/unicitynetwork/bft-core/evm/registry/schema"
	"github.com/unicitynetwork/bft-core/internal/testutils/registryvectors"
)

func vectors(t *testing.T, file, op string) []struct {
	Name          string
	Input, Expect json.RawMessage
} {
	return registryvectors.Read(t, filepath.Join("../../../testvectors/validator-registry", file), op)
}

func stateCode(t *testing.T, name string) uint8 {
	for k, v := range vrschema.OutputStateNames {
		if v == name {
			return k
		}
	}
	t.Fatalf("state %q", name)
	return 0
}

// TestRejectDueVectors runs reject.due through VerifyReject: a due vector is admitted with its reason, a not-due one refused. An
// admission failure is a predecessor other than the root's acknowledged result.
func TestRejectDueVectors(t *testing.T) {
	dep := rootregistry.Deployment{RootNetwork: 3, NetworkWord: vrschema.Keccak([]byte("net"))}
	r := vrschema.Keccak([]byte("R"))
	for _, v := range vectors(t, "statemachine.json", "reject.due") {
		var in struct {
			AdmissionFails bool   `json:"admissionFails"`
			ExpiresAt      uint64 `json:"expiresAt"`
			Progress       uint64 `json:"progress"`
			State          string `json:"state"`
		}
		var ex struct {
			Due    bool  `json:"due"`
			Reason uint8 `json:"reason"`
		}
		require.NoError(t, json.Unmarshal(v.Input, &in))
		require.NoError(t, json.Unmarshal(v.Expect, &ex))
		s := RejectState{Progress: in.Progress, Output: OutputState{ResultID: r, Network: dep.NetworkWord,
			Output: vrschema.OutputRecord{State: stateCode(t, in.State), ExpiresAtProgress: in.ExpiresAt, Predecessor: rootregistry.GenesisResult}}}
		if in.AdmissionFails {
			s.Output.Output.Predecessor = vrschema.Keccak([]byte("not the acknowledged result"))
		}
		reason := ex.Reason
		if !ex.Due {
			reason = recordcodec.RejExpired
		}
		err := VerifyReject(s, recordcodec.OutputRejected{ResultID: r, Reason: reason}, dep, rootregistry.GenesisResult, vrword.Word{})
		if ex.Due {
			require.NoError(t, err, v.Name)
			for _, other := range []uint8{recordcodec.RejExpired, recordcodec.RejInvalidated, recordcodec.RejInvalid} {
				if other != ex.Reason {
					require.ErrorIs(t, VerifyReject(s, recordcodec.OutputRejected{ResultID: r, Reason: other}, dep, rootregistry.GenesisResult, vrword.Word{}), ErrReject,
						"%s: only the table's reason", v.Name)
				}
			}
		} else {
			require.ErrorIs(t, err, ErrReject, v.Name)
		}
	}
}

// TestViewReplayVectors runs view.replay through RootState.ApplyHandoffView: the committed view, its open time and the level come from
// the root state; derivability, a committed Prepare, the carrying block's count and time from committed history.
func TestViewReplayVectors(t *testing.T) {
	intent := vrschema.Keccak([]byte("intent"))
	for _, v := range vectors(t, "statemachine.json", "view.replay") {
		var in struct {
			BlockUCTime string                    `json:"blockUcTime"`
			Replay      backoff.HandoffViewReplay `json:"replay"`
			View        uint64                    `json:"view"`
		}
		var ex struct {
			Error string `json:"error"`
			Valid bool   `json:"valid"`
		}
		require.NoError(t, json.Unmarshal(v.Input, &in))
		require.NoError(t, json.Unmarshal(v.Expect, &ex))
		block, err := strconv.ParseUint(in.BlockUCTime, 10, 64)
		require.NoError(t, err)
		rp := in.Replay
		require.True(t, rp.BackoffAgrees, "the vectors exercise the replay rule, not the bookkeeping")
		s := rootregistry.GenesisRootState(5, rp.N)
		s.Backoff.Level = rp.Level
		env := rootregistry.ViewEnv{IntentDerivable: rp.IntentDerivable, PrepareCommitted: rp.PrepareCommitted, InBlock: rp.InBlock, BlockUCTime: block}
		if rp.CommittedView > 0 {
			s.Backoff.Intent, s.Backoff.LastView, s.OpenUCTime = intent[:], rp.CommittedView, rp.OpenUCTime
		} else {
			env.AnchorUCTime = rp.OpenUCTime
		}
		next, err := s.ApplyHandoffView(intent[:], in.View, env)
		if ex.Valid {
			require.NoError(t, err, v.Name)
			require.Equal(t, in.View, next.Backoff.LastView, v.Name)
			require.Equal(t, block, next.OpenUCTime, v.Name)
		} else {
			require.EqualError(t, err, ex.Error, v.Name)
		}
	}
}

func TestRootStateEncoding(t *testing.T) {
	w := newWorld(t)
	s := rootregistry.GenesisRootState(5, 4)
	s.Backoff.Intent, s.Backoff.LastView, s.OpenUCTime = make([]byte, 32), 2, 1234
	s.Backoff.Intent[0] = 7
	var err error
	s.Support, err = s.Support.Add(w.commitment(w.k[0], vrschema.RuleID("a")))
	require.NoError(t, err)
	raw, err := s.Encode()
	require.NoError(t, err)
	back, err := rootregistry.DecodeRootState(raw)
	require.NoError(t, err)
	again, err := back.Encode()
	require.NoError(t, err)
	require.Equal(t, raw, again)
	_, err = rootregistry.DecodeRootState(append(raw, 0))
	require.ErrorIs(t, err, rootregistry.ErrRootState)
	g := rootregistry.GenesisRootState(5, 4)
	g.OpenUCTime = 9
	_, err = g.Encode()
	require.ErrorIs(t, err, rootregistry.ErrRootState, "an open time without a committed view")
}

func TestResidenceRule(t *testing.T) {
	// T(1, 0) = 20 s; the wait is ceil(20000 * 1.0001) = 20002 ms
	require.False(t, backoff.ResidenceEligible(1000, 1000+20001, 1, 0, 4))
	require.True(t, backoff.ResidenceEligible(1000, 1000+20002, 1, 0, 4))
	require.False(t, backoff.ResidenceEligible(5000, 4000, 1, 0, 4), "a clock before seen is never eligible")
	require.False(t, backoff.ResidenceEligible(0, ^uint64(0), 9, 1<<40, 1), "a never timeout is never met")
}

// TestPlannedAttemptAlignment is the VT-05a row "plannedAttempt alignment": p+24 and p+25 (lapsed, cooling down) plan nothing, p+48
// nothing, p+49 the next attempt, exactly where a fresh Prepare (PrepareMayFollowLapse) and a RejectResult become admissible.
func TestPlannedAttemptAlignment(t *testing.T) {
	const p = 100
	prepared := &handoffstate.ControlState{Phase: "prepared", Attempt: 3, OrderedRound: p}
	for _, c := range []struct {
		round uint64
		ok    bool
	}{{p + 24, false}, {p + 25, false}, {p + 48, false}, {p + 49, true}} {
		k, ok, err := rootregistry.PlannedAttempt(prepared, backoff.Moment{Round: c.round})
		require.NoError(t, err)
		require.Equal(t, c.ok, ok, "round p+%d", c.round-p)
		if ok {
			require.EqualValues(t, 4, k)
		}
	}
	k, ok, err := rootregistry.PlannedAttempt(&handoffstate.ControlState{Phase: "idle"}, backoff.Moment{Round: 1})
	require.True(t, ok && err == nil && k == 0)
	k, ok, _ = rootregistry.PlannedAttempt(&handoffstate.ControlState{Phase: "aborted", Attempt: 7}, backoff.Moment{Round: 1})
	require.True(t, ok && k == 8)
	_, ok, err = rootregistry.PlannedAttempt(&handoffstate.ControlState{Phase: "aborted", Attempt: ^uint64(0)}, backoff.Moment{Round: 1})
	require.False(t, ok)
	require.ErrorIs(t, err, backoff.ErrHandoffApproval, "attempt exhaustion is checked, never a wrap")
	_, ok, _ = rootregistry.PlannedAttempt(&handoffstate.ControlState{Phase: "committed", Attempt: 1}, backoff.Moment{Round: 1})
	require.False(t, ok, "a running handoff plans nothing")
	_, ok, _ = rootregistry.PlannedAttempt(&handoffstate.ControlState{Phase: "prepared", OrderedRound: ^uint64(0) - 10}, backoff.Moment{Round: ^uint64(0)})
	require.False(t, ok, "the cooldown comparison never overflows")
}
