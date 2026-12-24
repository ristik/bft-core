package cmd

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	q3format "github.com/unicitynetwork/bft-core/core/epoch/format"
	"github.com/unicitynetwork/bft-core/core/epoch/trust"
	handoffstate "github.com/unicitynetwork/bft-core/core/handoff/state"
	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	"github.com/unicitynetwork/bft-core/core/quorumweight"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	abcrypto "github.com/unicitynetwork/bft-go-base/crypto"
)

type recoveryReceiptOperator struct {
	handoffOperatorStub
	plan       abdrc.HandoffApprovalMsg
	receipt    consensus.RecoveryEndorsement
	planErr    error
	intentErr  error
	receiptErr error
}

func (s *recoveryReceiptOperator) PlanVRRecovery() (abdrc.HandoffApprovalMsg, error) {
	return s.plan, s.planErr
}

func (s *recoveryReceiptOperator) AcceptHandoffIntent(plan abdrc.HandoffApprovalMsg) error {
	if s.intentErr != nil {
		return s.intentErr
	}
	return s.handoffOperatorStub.AcceptHandoffIntent(plan)
}

func (s *recoveryReceiptOperator) EndorseRecovery(_ context.Context, _ abdrc.HandoffApprovalMsg) (consensus.RecoveryEndorsement, error) {
	return s.receipt, s.receiptErr
}

func recoveryReceiptFixture(t *testing.T, weights []uint64, config q3format.ProtocolConfig) (abdrc.HandoffApprovalMsg, []consensus.RecoveryEndorsement) {
	t.Helper()
	fill := func(b byte) []byte { return bytes.Repeat([]byte{b}, 32) }
	incumbent := q3format.BodyV3{Network: config.Network, Epoch: 2, EarliestActivation: 20,
		StateSummary: fill(1), ChangeRecordHash: fill(2), PredecessorHash: fill(3), Config: config}
	signers := make([]abcrypto.Signer, len(weights))
	var total uint64
	for i, weight := range weights {
		signer, err := abcrypto.NewInMemorySecp256K1Signer()
		require.NoError(t, err)
		verifier, err := signer.Verifier()
		require.NoError(t, err)
		key, err := verifier.MarshalPublicKey()
		require.NoError(t, err)
		incumbent.Members = append(incumbent.Members, trust.Member{StakingID: fmt.Sprintf("s%d", i),
			NodeID: fmt.Sprintf("n%d", i), ConsensusKey: key, Weight: weight})
		signers[i] = signer
		total += weight
	}
	var err error
	incumbent.RootThreshold, err = quorumweight.Threshold(total)
	require.NoError(t, err)
	require.NoError(t, incumbent.Validate())
	prior := incumbent.Identity()
	successor := incumbent
	successor.Epoch, successor.EarliestActivation = 3, 40
	successor.PredecessorHash = prior[:]
	require.NoError(t, successor.Validate())
	plan := abdrc.HandoffApprovalMsg{Body: successor.Encode(), Candidate: fill(4), Attempt: 1}
	id := successor.Identity()
	parent := fill(5)
	record := handoffstate.OrderedHandoffRecord{Network: incumbent.Network, Epoch: incumbent.Epoch, Attempt: plan.Attempt,
		PredecessorBodyID: prior[:], NextBodyID: id[:],
		FrozenID: handoffstate.D4FrozenID(id[:], successor.StateSummary, parent, plan.Candidate, plan.Attempt, prior[:])}
	domain, err := storage.EndorsementBytes(record)
	require.NoError(t, err)
	abort, err := storage.AbortEndorsementBytes(record)
	require.NoError(t, err)
	receipts := make([]consensus.RecoveryEndorsement, len(weights))
	for i, member := range incumbent.Members {
		sig, err := signers[i].SignBytes(domain)
		require.NoError(t, err)
		abortSig, err := signers[i].SignBytes(abort)
		require.NoError(t, err)
		receipts[i] = consensus.RecoveryEndorsement{IncumbentBody: incumbent.Encode(), Signer: member.NodeID,
			FrozenParent: parent, Signature: sig, AbortSignature: abortSig}
	}
	return plan, receipts
}

func TestVRRecoveryProposeCountsAuthenticatedIncumbentVotes(t *testing.T) {
	plan, receipts := recoveryReceiptFixture(t, []uint64{9999, 9999, 9999, 5000, 4999}, q3format.Q3ConfigGovernedGenesis(5, [32]byte{1}))
	run := func(t *testing.T, operators ...*recoveryReceiptOperator) (string, error) {
		t.Helper()
		var endpoints []string
		for _, operator := range operators {
			mux := http.NewServeMux()
			mux.HandleFunc("POST /api/v1/handoff/plan", rootHandoffPlanHandler(operator))
			mux.HandleFunc("POST /api/v1/handoff/intent", rootHandoffIntentHandler(operator))
			mux.HandleFunc("POST /api/v1/handoff/endorse", rootHandoffEndorseHandler(operator))
			server := httptest.NewServer(mux)
			t.Cleanup(server.Close)
			endpoints = append(endpoints, server.URL)
		}
		cmd := newRootCmd()
		var stdout bytes.Buffer
		cmd.SetOut(&stdout)
		cmd.SetErr(&bytes.Buffer{})
		cmd.SetArgs([]string{"handoff", "propose", "--vr-recovery", "--root-rpc", strings.Join(endpoints, ",")})
		err := cmd.Execute()
		return stdout.String(), err
	}
	op := func(i int) *recoveryReceiptOperator {
		return &recoveryReceiptOperator{plan: plan, receipt: receipts[i]}
	}
	t.Run("three heavy incumbents succeed even with five configured endpoints", func(t *testing.T) {
		first, second, third, fourth, fifth := op(0), op(1), op(2), op(3), op(4)
		fourth.receiptErr = errors.New("light root unavailable for endorsement")
		fifth.receiptErr = fourth.receiptErr
		out, err := run(t, first, second, third, fourth, fifth)
		require.NoError(t, err)
		require.Contains(t, out, "submitted 3 root endorsements")
	})
	t.Run("the available quorum can also plan and accept intents", func(t *testing.T) {
		light := op(3)
		light.planErr, light.intentErr = errors.New("unavailable"), errors.New("unavailable")
		other := op(4)
		other.intentErr = light.intentErr
		out, err := run(t, light, op(0), op(1), op(2), other)
		require.NoError(t, err)
		require.Contains(t, out, "submitted 3 root endorsements")
	})
	t.Run("a selected subset must meet the full incumbent threshold", func(t *testing.T) {
		_, err := run(t, op(0), op(3), op(4))
		require.ErrorContains(t, err, "19998 votes (incumbent quorum 26665)")
	})
	t.Run("different RPC endpoints for the same validator count once", func(t *testing.T) {
		_, err := run(t, op(0), op(1), op(0))
		require.ErrorIs(t, err, quorumweight.ErrDuplicateSigner)
	})
	t.Run("an endpoint cannot assert another validator's identity", func(t *testing.T) {
		wrong := op(0)
		wrong.receipt.Signer = receipts[2].Signer
		_, err := run(t, op(1), op(2), wrong)
		require.ErrorContains(t, err, "invalid signature")
	})
	t.Run("another incumbent with a different threshold is refused", func(t *testing.T) {
		_, other := recoveryReceiptFixture(t, []uint64{1, 1, 1, 1, 1}, q3format.Q3ConfigGovernedGenesis(5, [32]byte{1}))
		wrong := op(0)
		wrong.receipt = other[0]
		_, err := run(t, op(1), op(2), wrong)
		require.ErrorContains(t, err, "incumbent does not match the plan")
	})
	t.Run("a different frozen parent is refused", func(t *testing.T) {
		wrong := op(0)
		wrong.receipt.FrozenParent = bytes.Repeat([]byte{99}, 32)
		_, err := run(t, op(1), op(2), wrong)
		require.Error(t, err)
	})
	t.Run("a unit-weight V3 recovery on the old profile has its original full-committee quorum", func(t *testing.T) {
		unitPlan, unitReceipts := recoveryReceiptFixture(t, []uint64{1, 1, 1, 1, 1}, q3format.Q3Config(5, [32]byte{1}))
		var operators []*recoveryReceiptOperator
		for i := range unitReceipts {
			operators = append(operators, &recoveryReceiptOperator{plan: unitPlan, receipt: unitReceipts[i]})
		}
		operators[4].receiptErr = errors.New("unavailable")
		out, err := run(t, operators...)
		require.NoError(t, err)
		require.Contains(t, out, "submitted 4 root endorsements")
		operators[3].receiptErr = errors.New("unavailable")
		_, err = run(t, operators...)
		require.ErrorContains(t, err, "3 votes (incumbent quorum 4)")
	})
}

func TestVRRecoverySlowIntentsCannotDelayAvailableQuorum(t *testing.T) {
	plan, receipts := recoveryReceiptFixture(t, []uint64{9000, 9000, 9000, 9000, 1000, 1000, 1000}, q3format.Q3ConfigGovernedGenesis(5, [32]byte{1}))
	const requestTimeout = time.Second
	// Three serial intent timeouts would outlast the Prepare window. The
	// available roots carry 36000 votes against a threshold of 26001.
	const prepareWindow = 2500 * time.Millisecond
	var prepared atomic.Pointer[time.Time]
	var slowIntents, slowEndorsements, retriedEndorsements atomic.Int32
	var endpoints []string
	for _, i := range []int{0, 4, 5, 6, 1, 2, 3} {
		operator := &recoveryReceiptOperator{plan: plan, receipt: receipts[i]}
		mux := http.NewServeMux()
		mux.HandleFunc("POST /api/v1/handoff/plan", func(w http.ResponseWriter, r *http.Request) {
			now := time.Now()
			prepared.Store(&now)
			rootHandoffPlanHandler(operator)(w, r)
		})
		mux.HandleFunc("POST /api/v1/handoff/intent", func(w http.ResponseWriter, r *http.Request) {
			if i >= 4 {
				slowIntents.Add(1)
				// Withhold the response past the client's request deadline.
				time.Sleep(requestTimeout + 100*time.Millisecond)
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			rootHandoffIntentHandler(operator)(w, r)
		})
		mux.HandleFunc("POST /api/v1/handoff/endorse", func(w http.ResponseWriter, r *http.Request) {
			if i >= 4 {
				slowEndorsements.Add(1)
				http.Error(w, "unavailable", http.StatusServiceUnavailable)
				return
			}
			if start := prepared.Load(); start == nil || time.Since(*start) > prepareWindow {
				http.Error(w, "the Prepare's freeze has lapsed", http.StatusUnprocessableEntity)
				return
			}
			operator.mu.Lock()
			intents := operator.intents
			operator.mu.Unlock()
			if (i == 0 && intents != 0) || (i != 0 && intents != 1) {
				http.Error(w, "unexpected intent registration", http.StatusUnprocessableEntity)
				return
			}
			if i == 1 && retriedEndorsements.Add(1) == 1 {
				http.Error(w, "before the handoff is prepared", http.StatusUnprocessableEntity)
				return
			}
			rootHandoffEndorseHandler(operator)(w, r)
		})
		server := httptest.NewServer(mux)
		t.Cleanup(server.Close)
		endpoints = append(endpoints, server.URL)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	accepted, err := proposeOnce(ctx, &http.Client{Timeout: requestTimeout}, endpoints, []byte(`{"vrRecovery":true}`), nil, 5*time.Second, false, true)
	require.NoError(t, err)
	require.Equal(t, 4, accepted)
	require.EqualValues(t, 3, slowIntents.Load())
	require.Zero(t, slowEndorsements.Load())
	require.EqualValues(t, 2, retriedEndorsements.Load())
}
