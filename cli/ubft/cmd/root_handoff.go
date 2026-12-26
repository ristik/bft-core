package cmd

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/spf13/cobra"
	assignment "github.com/unicitynetwork/bft-core/core/handoff/assignment"
	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	"github.com/unicitynetwork/bft-core/core/quorumweight"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus"
	"github.com/unicitynetwork/bft-go-base/types"
	basehex "github.com/unicitynetwork/bft-go-base/types/hex"
)

type rootHandoffOperator interface {
	PlanHandoff(*types.RootTrustBaseV1, *assignment.Proposal) (abdrc.HandoffApprovalMsg, error)
	AcceptHandoffIntent(abdrc.HandoffApprovalMsg) error
	EndorseHandoff(context.Context, abdrc.HandoffApprovalMsg) error
}

type rootHandoffAbortOperator interface {
	SubmitHandoffAbort(context.Context, abdrc.HandoffAbortTarget) (abdrc.HandoffAbortStatus, error)
	HandoffAbortStatus(abdrc.HandoffAbortTarget) (abdrc.HandoffAbortStatus, error)
}

type rootHandoffPlanRequest struct {
	NextTrustBase *types.RootTrustBaseV1 `json:"nextTrustBase"`
	// EVMAssignment asks for an EVM-only assignment change (H3). The root members of NextTrustBase must be
	// the installed ones; combining a root and an EVM membership change is refused.
	EVMAssignment *assignment.Proposal `json:"evmAssignment,omitempty"`
	// Q3Receipts, when present, makes the plan a V3 plan: NextTrustBase's stakes are the exact weights of the successor committee,
	// and these are the readiness receipts of every member for the candidate the q3-candidate endpoint derived (q3format.EncodeReceipts).
	Q3Receipts basehex.Bytes `json:"q3Receipts,omitempty"`
	// Q3 asks for a V3 plan without receipts: the exact recovery K needs none (the root decides by the verified candidate kind and refuses any
	// other candidate that carries fewer than every member's receipt). With receipts it is implied.
	Q3 bool `json:"q3,omitempty"`
	// VRRecovery asks a VR-mode root for the exact recovery of the committed, unacknowledged primary (#1221): the root derives the plan from
	// its own committed state (the successor is K of the retained authorization) and holds it as its intent; NextTrustBase and EVMAssignment
	// are not read. The VR admission rules are unchanged: the leader orders its Prepare, J''s root quorum endorses, and the chain admits the Freeze v3 companion.
	VRRecovery bool `json:"vrRecovery,omitempty"`
}

// rootHandoffVRRecoveryPlanner is a VR-mode root that plans the exact recovery of its pending primary.
type rootHandoffVRRecoveryPlanner interface {
	PlanVRRecovery() (abdrc.HandoffApprovalMsg, error)
}

func localOperatorRequest(w http.ResponseWriter, r *http.Request) bool {
	return operatorRequest(w, r, "application/json")
}

func operatorRequest(w http.ResponseWriter, r *http.Request, contentType string) bool {
	if !operatorSources().allows(remoteHost(r.RemoteAddr)) {
		http.Error(w, "local operator access required", http.StatusForbidden)
		return false
	}
	if !operatorHostAllowed(r.Host) {
		http.Error(w, "the request names a host the operator endpoints do not serve", http.StatusForbidden)
		return false
	}
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mediaType != contentType || r.Header.Get("Origin") != "" {
		http.Error(w, contentType+" without Origin required", http.StatusUnsupportedMediaType)
		return false
	}
	return true
}

func rootHandoffPlanHandler(operator rootHandoffOperator) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !localOperatorRequest(w, r) {
			return
		}
		var request rootHandoffPlanRequest
		if json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&request) != nil {
			http.Error(w, "invalid handoff plan request", http.StatusBadRequest)
			return
		}
		// The plan names no EVM parent: the root binds it when the Prepare is ordered.
		var plan abdrc.HandoffApprovalMsg
		var err error
		if request.VRRecovery {
			planner, ok := operator.(rootHandoffVRRecoveryPlanner)
			if !ok {
				http.Error(w, "this root is not a VR-mode root", http.StatusUnprocessableEntity)
				return
			}
			plan, err = planner.PlanVRRecovery()
		} else if request.Q3 || len(request.Q3Receipts) != 0 {
			planner, ok := operator.(rootHandoffQ3Planner)
			if !ok {
				http.Error(w, "this root is not running the Q3 lane", http.StatusUnprocessableEntity)
				return
			}
			plan, err = planner.PlanHandoffV3(request.NextTrustBase, request.EVMAssignment, request.Q3Receipts)
		} else {
			plan, err = operator.PlanHandoff(request.NextTrustBase, request.EVMAssignment)
		}
		if err != nil {
			http.Error(w, err.Error(), http.StatusUnprocessableEntity)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(plan)
	}
}

// rootHandoffIntentHandler registers a plan another validator's endpoint built, so that whichever validator leads can order the
// Prepare for it.
func rootHandoffIntentHandler(operator rootHandoffOperator) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !localOperatorRequest(w, r) {
			return
		}
		var plan abdrc.HandoffApprovalMsg
		if json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&plan) != nil {
			http.Error(w, "invalid handoff intent", http.StatusBadRequest)
			return
		}
		if err := operator.AcceptHandoffIntent(plan); err != nil {
			http.Error(w, err.Error(), http.StatusUnprocessableEntity)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}
}

// rootNodeIDHeader names the root that accepted an endorsement request.
const rootNodeIDHeader = "Unicity-Root-Node-Id"

type namedRoot interface{ NodeID() string }

var _ namedRoot = (*consensus.ConsensusManager)(nil)

func rootHandoffEndorseHandler(operator rootHandoffOperator) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !localOperatorRequest(w, r) {
			return
		}
		var plan abdrc.HandoffApprovalMsg
		if json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&plan) != nil {
			http.Error(w, "invalid handoff endorsement", http.StatusBadRequest)
			return
		}
		if r.URL.Query().Get("receipt") == "1" {
			endorser, ok := operator.(interface {
				EndorseRecovery(context.Context, abdrc.HandoffApprovalMsg) (consensus.RecoveryEndorsement, error)
			})
			if !ok {
				http.Error(w, "this root cannot return a recovery endorsement", http.StatusUnprocessableEntity)
				return
			}
			receipt, err := endorser.EndorseRecovery(r.Context(), plan)
			if err != nil {
				http.Error(w, err.Error(), http.StatusUnprocessableEntity)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(receipt)
			return
		}
		if err := operator.EndorseHandoff(r.Context(), plan); err != nil {
			http.Error(w, err.Error(), http.StatusUnprocessableEntity)
			return
		}
		// who endorsed, so that `propose` can weigh the answer
		if named, ok := operator.(namedRoot); ok {
			w.Header().Set(rootNodeIDHeader, named.NodeID())
		}
		w.WriteHeader(http.StatusNoContent)
	}
}

func rootHandoffAbortHandler(operator rootHandoffAbortOperator) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !localOperatorRequest(w, r) {
			return
		}
		var target abdrc.HandoffAbortTarget
		if err := decodeHandoffAbortTarget(w, r, &target); err != nil {
			http.Error(w, "invalid handoff abort target", http.StatusBadRequest)
			return
		}
		status, err := operator.SubmitHandoffAbort(r.Context(), target)
		if err != nil {
			http.Error(w, err.Error(), http.StatusConflict)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusAccepted)
		_ = json.NewEncoder(w).Encode(status)
	}
}

func rootHandoffAbortStatusHandler(operator rootHandoffAbortOperator) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !localOperatorRequest(w, r) {
			return
		}
		var target abdrc.HandoffAbortTarget
		if err := decodeHandoffAbortTarget(w, r, &target); err != nil {
			http.Error(w, "invalid handoff abort target", http.StatusBadRequest)
			return
		}
		status, err := operator.HandoffAbortStatus(target)
		if err != nil {
			http.Error(w, err.Error(), http.StatusConflict)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(status)
	}
}

func decodeHandoffAbortTarget(w http.ResponseWriter, r *http.Request, target *abdrc.HandoffAbortTarget) error {
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return err
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		return errors.New("trailing JSON value")
	}
	return nil
}

func newRootCmd() *cobra.Command {
	root := &cobra.Command{Use: "root", Short: "Root chain operator commands"}
	handoff := &cobra.Command{Use: "handoff", Short: "Profile-2 validator handoff"}
	var nextFile, rootRPCs, nextEVMAssignment, readinessReceipts string
	var q3Plan, vrRecovery bool
	var prepareTimeout time.Duration
	var maxAttempts int
	propose := &cobra.Command{Use: "propose", Short: "Request old-validator endorsements for a new root trust base", Long: "Plans the handoff, has the root order a Prepare for it (which freezes the EVM and binds the frozen parent), and then collects the\n" +
		"old validators' endorsements of that Prepare-bound state. The plan names no EVM parent. Endorsements are refused until the Prepare\n" +
		"is committed, so this command waits for it (--prepare-timeout); a Prepare that gets no Freeze within the lapse window is dead and the\n" +
		"command must be run again for the next attempt.", RunE: func(cmd *cobra.Command, _ []string) error {
		var endpoints []string
		for _, endpoint := range strings.Split(rootRPCs, ",") {
			if endpoint = strings.TrimRight(strings.TrimSpace(endpoint), "/"); endpoint != "" {
				endpoints = append(endpoints, endpoint)
			}
		}
		request, epoch, err := planRequestFor(vrRecovery, nextFile, nextEVMAssignment, readinessReceipts, q3Plan)
		if err != nil {
			return err
		}
		if len(endpoints) == 0 {
			return errors.New("root RPC endpoints required")
		}
		client := &http.Client{Timeout: 5 * time.Second}
		// A VR recovery authenticates the incumbent committee from its own receipts; every other handover weighs the endorsers by the
		// committee being left, read before anything is planned.
		var committee *types.RootTrustBaseV1
		if !vrRecovery {
			if committee, err = currentCommittee(cmd.Context(), endpoints, epoch); err != nil {
				return err
			}
		}
		for attemptNo := 1; ; attemptNo++ {
			accepted, err := proposeOnce(cmd.Context(), client, endpoints, request, committee, prepareTimeout, attemptNo > 1, vrRecovery)
			if err == nil {
				if vrRecovery {
					_, err = fmt.Fprintf(cmd.OutOrStdout(), "submitted %d root endorsements for the VR recovery\n", accepted)
					return err
				}
				_, err = fmt.Fprintf(cmd.OutOrStdout(), "submitted %d root endorsements for epoch %d\n", accepted, epoch)
				return err
			}
			if !errors.Is(err, ErrHandoffLapsed) {
				return err
			}
			// The attempt's Prepare lapsed (no Freeze in time): the EVM certifies again and the attempt is dead. Re-plan for the next
			// attempt, a bounded number of times.
			if attemptNo >= maxAttempts {
				return fmt.Errorf("%w: gave up after %d attempts", ErrHandoffLapsed, attemptNo)
			}
			fmt.Fprintf(cmd.ErrOrStderr(), "attempt %d lapsed before it was endorsed; re-planning attempt %d\n", attemptNo, attemptNo+1)
		}
	}}
	propose.Flags().StringVar(&nextFile, "next-trust-base", "", "next epoch trust base JSON")
	propose.Flags().StringVar(&nextEVMAssignment, "next-evm-assignment", "",
		"coupled validator assignment change (JSON: validators and one proof of possession per successor key, see `handoff evm-pop`)")
	propose.Flags().IntVar(&maxAttempts, "max-attempts", 3, "how many attempts to plan when a Prepare lapses before it is endorsed (each lapse makes the attempt dead)")
	propose.Flags().DurationVar(&prepareTimeout, "prepare-timeout", 60*time.Second, "how long to wait for the root to commit the Prepare before endorsing")
	propose.Flags().StringVar(&rootRPCs, "root-rpc", "", "comma-separated local old validator RPC URLs")
	propose.Flags().BoolVar(&vrRecovery, "vr-recovery", false, vrRecoveryFlagHelp)
	_ = propose.MarkFlagRequired("root-rpc")
	propose.Flags().StringVar(&readinessReceipts, "readiness-receipts", "",
		"comma-separated V3 readiness receipt files for this candidate (`handoff q3-readiness`). The pinned protocol requires either unanimity or a quorum")
	propose.Flags().BoolVar(&q3Plan, "q3", false, "plan an exact-K recovery as a V3 handoff without readiness receipts")
	handoff.AddCommand(propose, newPlanRequestCmd())
	handoff.AddCommand(newQ3CandidateCmd(), newQ3ReadinessCmd(), newQ3ActivationCmd())
	handoff.AddCommand(newEVMContextCmd(), newEVMAuthorizationCmd(), newEVMPoPCmd(), newEVMAssembleCmd(), newShardAssembleCmd())
	var networkID, oldEpoch, attempt uint64
	var predecessorBodyID, nextBodyID, abortRPCs string
	var abortTimeout time.Duration
	abort := &cobra.Command{Use: "abort", Short: "Request an old-validator quorum abort of a prepared root handoff", RunE: func(cmd *cobra.Command, _ []string) error {
		predecessor, err := parseHandoffID(predecessorBodyID)
		if err != nil {
			return fmt.Errorf("predecessor body id: %w", err)
		}
		next, err := parseHandoffID(nextBodyID)
		if err != nil {
			return fmt.Errorf("next body id: %w", err)
		}
		endpoints := splitHandoffRPCs(abortRPCs)
		if len(endpoints) == 0 {
			return errors.New("root RPC endpoints required")
		}
		target := abdrc.HandoffAbortTarget{Network: networkID, OldEpoch: oldEpoch,
			PredecessorBodyID: predecessor, Attempt: attempt, NextBodyID: next}
		requestBody, err := json.Marshal(target)
		if err != nil {
			return err
		}
		client := &http.Client{Timeout: 5 * time.Second}
		var wg sync.WaitGroup
		accepted := make(chan error, len(endpoints))
		for _, endpoint := range endpoints {
			wg.Add(1)
			go func(endpoint string) {
				defer wg.Done()
				var status abdrc.HandoffAbortStatus
				accepted <- handoffPost(cmd.Context(), client, strings.TrimRight(endpoint, "/")+"/api/v1/handoff/abort", requestBody, &status)
			}(endpoint)
		}
		wg.Wait()
		close(accepted)
		submitted := false
		var submitErrors []error
		for err := range accepted {
			if err == nil {
				submitted = true
			} else {
				submitErrors = append(submitErrors, err)
			}
		}
		if !submitted {
			for _, endpoint := range endpoints {
				var status abdrc.HandoffAbortStatus
				if err := handoffPost(cmd.Context(), client, strings.TrimRight(endpoint, "/")+"/api/v1/handoff/abort/status", requestBody, &status); err != nil {
					continue
				}
				if status.State == "committed" {
					_, err := fmt.Fprintf(cmd.OutOrStdout(), "Abort already committed: record %s ordered at round %d; committed root block %s at round %d%s\n", status.RecordID, status.OrderedRound, status.CommittedRootID, status.CommittedRootRound, abortOutcomeNote(status))
					return err
				}
				if status.State == "too_late" {
					_, _ = fmt.Fprintf(cmd.OutOrStdout(), "too late: matching handoff H is committed as record %s at round %d; Abort was not ordered\n", status.RecordID, status.OrderedRound)
					return errors.New("handoff already committed; operator abort cannot rewind it")
				}
			}
			return fmt.Errorf("abort approval was not submitted: %w", errors.Join(submitErrors...))
		}
		if abortTimeout <= 0 {
			abortTimeout = 2 * time.Minute
		}
		deadline := time.Now().Add(abortTimeout)
		ticker := time.NewTicker(500 * time.Millisecond)
		defer ticker.Stop()
		last := abdrc.HandoffAbortStatus{State: "pending", Target: target}
		for {
			pollCtx, cancel := context.WithDeadline(cmd.Context(), deadline)
			for _, endpoint := range endpoints {
				var status abdrc.HandoffAbortStatus
				if err := handoffPost(pollCtx, client, strings.TrimRight(endpoint, "/")+"/api/v1/handoff/abort/status", requestBody, &status); err == nil {
					last = status
					if status.State == "committed" {
						cancel()
						_, err := fmt.Fprintf(cmd.OutOrStdout(), "committed Abort record %s ordered at round %d; committed root block %s at round %d%s\n", status.RecordID, status.OrderedRound, status.CommittedRootID, status.CommittedRootRound, abortOutcomeNote(status))
						return err
					}
					if status.State == "too_late" {
						cancel()
						_, _ = fmt.Fprintf(cmd.OutOrStdout(), "too late: matching handoff H is committed as record %s at round %d; Abort was not ordered\n", status.RecordID, status.OrderedRound)
						return errors.New("handoff already committed; operator abort cannot rewind it")
					}
				}
			}
			cancel()
			if time.Now().After(deadline) {
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "abort approval submitted; outcome %s/unknown (record %s, ordered round %d)\n", last.State, last.RecordID, last.OrderedRound)
				return errors.New("timed out waiting for committed Abort evidence")
			}
			select {
			case <-cmd.Context().Done():
				return cmd.Context().Err()
			case <-ticker.C:
			}
		}
	}}
	abort.Flags().Uint64Var(&networkID, "network", 0, "network id of the old trust base")
	abort.Flags().Uint64Var(&oldEpoch, "old-epoch", 0, "old root epoch")
	abort.Flags().StringVar(&predecessorBodyID, "predecessor-body-id", "", "old trust-base body id (32-byte hex)")
	abort.Flags().Uint64Var(&attempt, "attempt", 0, "exact ordered attempt to abort")
	abort.Flags().StringVar(&nextBodyID, "next-body-id", "", "attempt's successor body id (32-byte hex)")
	abort.Flags().StringVar(&abortRPCs, "root-rpc", "", "comma-separated old validator loopback RPC URLs (through controlled tunnels)")
	abort.Flags().DurationVar(&abortTimeout, "timeout", 2*time.Minute, "maximum wait for committed Abort evidence")
	_ = abort.MarkFlagRequired("network")
	_ = abort.MarkFlagRequired("old-epoch")
	_ = abort.MarkFlagRequired("predecessor-body-id")
	_ = abort.MarkFlagRequired("attempt")
	_ = abort.MarkFlagRequired("next-body-id")
	_ = abort.MarkFlagRequired("root-rpc")
	handoff.AddCommand(abort)
	root.AddCommand(handoff)
	return root
}

func splitHandoffRPCs(value string) []string {
	var endpoints []string
	for _, endpoint := range strings.Split(value, ",") {
		if endpoint = strings.TrimSpace(endpoint); endpoint != "" {
			endpoints = append(endpoints, endpoint)
		}
	}
	return endpoints
}

func parseHandoffID(value string) ([]byte, error) {
	decoded, err := hex.DecodeString(strings.TrimPrefix(value, "0x"))
	if err != nil || len(decoded) != 32 {
		return nil, errors.New("must be exactly 32 bytes of hexadecimal data")
	}
	return decoded, nil
}

func handoffPost(ctx context.Context, client *http.Client, url string, body []byte, out any) error {
	return handoffPostWithLimit(ctx, client, url, body, out, 1<<20)
}

func handoffPostWithLimit(ctx context.Context, client *http.Client, url string, body []byte, out any, maxResponseBytes int64) error {
	_, err := handoffExchange(ctx, client, url, body, out, maxResponseBytes)
	return err
}

// handoffExchange is handoffPostWithLimit that also returns the response headers.
func handoffExchange(ctx context.Context, client *http.Client, url string, body []byte, out any, maxResponseBytes int64) (http.Header, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	request.Header.Set("Content-Type", "application/json")
	response, err := client.Do(request)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		data, _ := io.ReadAll(io.LimitReader(response.Body, 1024))
		return response.Header, fmt.Errorf("%s: %s: %s", url, response.Status, string(data))
	}
	if out != nil {
		return response.Header, json.NewDecoder(io.LimitReader(response.Body, maxResponseBytes)).Decode(out)
	}
	return response.Header, nil
}

const vrRecoveryFlagHelp = "plan the exact recovery of a VR chain's committed, unacknowledged primary (#1221): the root derives the successor (K of the retained authorization) from its own committed state; no trust base, assignment or receipts are given"

// planRequestFor is buildPlanRequest, or the request of a VR exact recovery, which names nothing: the root derives all of it.
func planRequestFor(vrRecovery bool, nextFile, nextEVMAssignment, readinessReceipts string, q3Plan bool) ([]byte, uint64, error) {
	if vrRecovery {
		if nextFile != "" || nextEVMAssignment != "" || readinessReceipts != "" || q3Plan {
			return nil, 0, errors.New("--vr-recovery takes no trust base, assignment, receipts or --q3")
		}
		request, err := json.Marshal(rootHandoffPlanRequest{VRRecovery: true})
		return request, 0, err
	}
	if nextFile == "" {
		return nil, 0, errors.New("--next-trust-base is required")
	}
	return buildPlanRequest(nextFile, nextEVMAssignment, readinessReceipts, q3Plan)
}

// buildPlanRequest is the plan request `propose` sends to the first root: the next trust base, the coupled EVM assignment (checked against it), and the
// readiness receipts as the V3 plan's encoded bytes. It does no network I/O, so an operator wrapper that cannot run `propose` in one process (the roots'
// loopback-only endpoints are in different namespaces) builds the same request with `handoff plan-request` and performs the plan, intent and endorse phases itself.
func buildPlanRequest(nextFile, nextEVMAssignment, readinessReceipts string, q3Plan bool) ([]byte, uint64, error) {
	raw, err := os.ReadFile(nextFile) // #nosec G304 -- operator supplied local file
	if err != nil {
		return nil, 0, err
	}
	var next types.RootTrustBaseV1
	if err = json.Unmarshal(raw, &next); err != nil {
		return nil, 0, err
	}
	planRequest := rootHandoffPlanRequest{NextTrustBase: &next, Q3: q3Plan}
	if nextEVMAssignment != "" {
		if planRequest.EVMAssignment, err = readEVMAssignment(nextEVMAssignment); err != nil {
			return nil, 0, err
		}
		if err = checkCoupledProposal(&next, planRequest.EVMAssignment); err != nil {
			return nil, 0, err
		}
	}
	if readinessReceipts != "" {
		if planRequest.Q3Receipts, err = readQ3Receipts(splitList(readinessReceipts)); err != nil {
			return nil, 0, err
		}
	}
	request, err := json.Marshal(planRequest)
	return request, next.Epoch, err
}

func newPlanRequestCmd() *cobra.Command {
	var nextFile, nextEVMAssignment, readinessReceipts, out string
	var q3Plan, vrRecovery bool
	cmd := &cobra.Command{Use: "plan-request", Short: "Write the plan request `propose` would send (no network)",
		Long: "Builds and checks the plan request of a handoff exactly as `propose` does and writes it to --out. It contacts no node. A wrapper that\n" +
			"runs the plan, intent and endorse phases itself (each inside one validator's network namespace) sends this file to the first root's\n" +
			"/api/v1/handoff/plan, the returned plan to every other root's /intent, and then to every root's /endorse.",
		RunE: func(cmd *cobra.Command, _ []string) error {
			request, _, err := planRequestFor(vrRecovery, nextFile, nextEVMAssignment, readinessReceipts, q3Plan)
			if err != nil {
				return err
			}
			return os.WriteFile(out, append(request, '\n'), 0o600)
		}}
	cmd.Flags().StringVar(&nextFile, "next-trust-base", "", "next epoch trust base JSON")
	cmd.Flags().StringVar(&nextEVMAssignment, "next-evm-assignment", "", "coupled validator assignment change (as for propose)")
	cmd.Flags().StringVar(&readinessReceipts, "readiness-receipts", "", "comma-separated readiness receipt files (as for propose)")
	cmd.Flags().BoolVar(&q3Plan, "q3", false, "plan as a V3 handoff without readiness receipts (as for propose)")
	cmd.Flags().StringVar(&out, "out", "", "the request file to write")
	cmd.Flags().BoolVar(&vrRecovery, "vr-recovery", false, vrRecoveryFlagHelp)
	_ = cmd.MarkFlagRequired("out")
	return cmd
}

// ErrHandoffLapsed is the typed outcome of a propose whose Prepare lapsed: no Freeze followed in time, the EVM certifies again and the
// attempt is dead. propose re-plans for the next attempt on its own, a bounded number of times, and returns this when it gives up.
var ErrHandoffLapsed = errors.New("root handoff: the Prepare lapsed before it was endorsed")

// proposeOnce plans one attempt, hands every validator the intent and endorses the Prepare-bound state at every validator, waiting
// for the Prepare. It returns the number of endorsements, or ErrHandoffLapsed when the validators report that the attempt's Prepare
// lapsed. A re-plan right after a lapse may find a validator that has not yet committed far enough to see the lapse, so its plan
// request is retried briefly.
func proposeOnce(ctx context.Context, client *http.Client, endpoints []string, request []byte, committee *types.RootTrustBaseV1,
	prepareTimeout time.Duration, replan, vrRecovery bool) (int, error) {
	var plan abdrc.HandoffApprovalMsg
	planDeadline := time.Now()
	if replan {
		planDeadline = planDeadline.Add(30 * time.Second)
	}
	planner := 0
	for {
		var err error
		// A governed recovery can proceed with an available weighted quorum.
		// A missing first endpoint need not prevent reaching that quorum.
		for i, endpoint := range endpoints {
			planner = i
			err = handoffPost(ctx, client, endpoint+"/api/v1/handoff/plan", request, &plan)
			if err == nil || !vrRecovery || (replan && time.Now().After(planDeadline)) {
				break
			}
		}
		if err == nil {
			break
		}
		if !replan || time.Now().After(planDeadline) {
			return 0, err
		}
		select {
		case <-ctx.Done():
			return 0, ctx.Err()
		case <-time.After(time.Second):
		}
	}
	data, err := json.Marshal(plan)
	if err != nil {
		return 0, err
	}
	var refusals []error
	endorsers := []string{endpoints[planner]}
	for i, endpoint := range endpoints {
		// Preserve each configured endpoint for duplicate-author detection.
		// Only the selected planning request already registered an intent.
		if i == planner {
			continue
		}
		// Ordinary handoffs still register every intent before endorsing.
		if !vrRecovery {
			if err := handoffPost(ctx, client, endpoint+"/api/v1/handoff/intent", data, nil); err != nil {
				return 0, fmt.Errorf("validator %s refused the plan: %w", endpoint, err)
			}
		}
		endorsers = append(endorsers, endpoint)
	}
	deadline := time.Now().Add(prepareTimeout)
	var wg sync.WaitGroup
	type endorsementResult struct {
		receipt consensus.RecoveryEndorsement
		signer  string // the root that accepted an ordinary endorsement request
		err     error
		lapsed  bool
	}
	results := make(chan endorsementResult, len(endorsers))
	for i, endpoint := range endorsers {
		wg.Add(1)
		go func(endpoint string, needsIntent bool, deadline time.Time) {
			defer wg.Done()
			// The planner already holds the intent. In VR recovery each other
			// endpoint accepts the intent and endorses independently, so an
			// unavailable endpoint cannot consume the healthy roots' Prepare window.
			if needsIntent {
				if err := handoffPost(ctx, client, endpoint+"/api/v1/handoff/intent", data, nil); err != nil {
					results <- endorsementResult{err: fmt.Errorf("validator %s refused the plan: %w", endpoint, err)}
					return
				}
				deadline = time.Now().Add(prepareTimeout)
			}
			for {
				var receipt consensus.RecoveryEndorsement
				url := endpoint + "/api/v1/handoff/endorse"
				var out any
				if vrRecovery {
					url += "?receipt=1"
					out = &receipt
				}
				header, err := handoffExchange(ctx, client, url, data, out, 1<<20)
				if err == nil || !strings.Contains(err.Error(), "before the handoff is prepared") || time.Now().After(deadline) {
					results <- endorsementResult{receipt: receipt, signer: header.Get(rootNodeIDHeader), err: err,
						lapsed: err != nil && strings.Contains(err.Error(), "the Prepare's freeze has lapsed")}
					return
				}
				select {
				case <-ctx.Done():
					results <- endorsementResult{err: ctx.Err()}
					return
				case <-time.After(time.Second):
				}
			}
		}(endpoint, vrRecovery && i != 0, deadline)
	}
	wg.Wait()
	close(results)
	accepted, lapsed := 0, false
	var recovery recoveryEndorsementTally
	var votes quorumweight.Tally
	for result := range results {
		if result.err != nil {
			lapsed = lapsed || result.lapsed
			refusals = append(refusals, result.err)
			continue
		}
		if vrRecovery {
			if err := recovery.add(plan, result.receipt); err != nil {
				return accepted, err
			}
		} else if err := addEndorser(&votes, committee, result.signer); err != nil {
			refusals = append(refusals, err)
			continue
		}
		accepted++
	}
	var quorum bool
	if vrRecovery {
		quorum = recovery.votes.Reached(recovery.threshold)
	} else {
		quorum = votes.Reached(committee.QuorumThreshold)
	}
	if !quorum {
		if lapsed {
			return accepted, fmt.Errorf("%w: %w", ErrHandoffLapsed, errors.Join(refusals...))
		}
		if vrRecovery {
			if recovery.threshold == 0 {
				return accepted, errors.Join(errors.New("no authenticated recovery endorsements"), errors.Join(refusals...))
			}
			return accepted, errors.Join(fmt.Errorf("only %d distinct validators endorsed with %d votes (incumbent quorum %d)", accepted, recovery.votes.Weight(), recovery.threshold), errors.Join(refusals...))
		}
		return accepted, fmt.Errorf("only %d/%d validators endorsed, with weight %d of the %d the committee's quorum needs: %w",
			accepted, len(endpoints), votes.Weight(), committee.QuorumThreshold, errors.Join(refusals...))
	}
	return accepted, nil
}

// currentCommittee is the trust base of the committee being left by a handoff into epoch next, from the first root that serves it.
func currentCommittee(ctx context.Context, endpoints []string, next uint64) (*types.RootTrustBaseV1, error) {
	if next < 2 {
		return nil, fmt.Errorf("the next trust base is of epoch %d, a handoff leads to epoch 2 or later", next)
	}
	var failures []error
	for _, endpoint := range endpoints {
		committee, err := fetchTrustBase(ctx, endpoint, next-1)
		if err == nil {
			return committee, nil
		}
		failures = append(failures, err)
	}
	return nil, fmt.Errorf("reading the current committee: %w", errors.Join(failures...))
}

// addEndorser counts one root's endorsement at its weight in the committee, once however many endpoints reach that root.
func addEndorser(votes *quorumweight.Tally, committee *types.RootTrustBaseV1, signer string) error {
	for _, node := range committee.RootNodes {
		if node.NodeID == signer {
			if err := votes.Add(signer, node.Stake); err != nil {
				return fmt.Errorf("endorsement of %q: %w", signer, err)
			}
			return nil
		}
	}
	return fmt.Errorf("an endpoint accepted the endorsement as %q, which is not in the committee of epoch %d (a root older than this command names none)",
		signer, committee.Epoch)
}

// abortOutcomeNote names how a committed Abort was authorized when the root reports it: expiry_abort is the old root QC's mandatory Abort of
// an expired endorsed attempt (no operator approvals were needed), signed_abort the operator's quorum-approved one. Empty for an older root.
func abortOutcomeNote(status abdrc.HandoffAbortStatus) string {
	note := ""
	if status.Outcome != "" {
		note = " (outcome " + status.Outcome
		if status.ProtectedBlocks != 0 {
			note += fmt.Sprintf(", %d protected ordinary blocks before the next Prepare", status.ProtectedBlocks)
		}
		note += ")"
	}
	return note
}
