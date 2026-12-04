package cmd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/spf13/cobra"

	"github.com/unicitynetwork/bft-core/core/epoch/runtime"
	"github.com/unicitynetwork/bft-go-base/types"
)

// A root that left the committee holds the package its successors install from, so it may stop only when they no longer need it (#1493). The software checks
// that: a successor root serves the complete package, and a certificate of the successor epoch exists.

const (
	leavePath = "/api/v1/q3/leave-check"
	// leaveCheckTimeout bounds the fetch of the package from the successors; leavePeerTimeout is for one of them.
	leaveCheckTimeout = 40 * time.Second
	leavePeerTimeout  = 10 * time.Second
)

// errNotLeft is returned while this root must go on running.
var errNotLeft = errors.New("this root must keep running")

type leaveResponse struct {
	NodeID string `json:"nodeId"`
	Epoch  uint64 `json:"epoch"`  // the first epoch without this root
	Server string `json:"server"` // the successor root that serves its verified package
}

// leaveCheck answers whether a root of the successor committee holds what this root's successors install from.
type leaveCheck struct {
	self         peer.ID
	genesisEpoch uint64
	installed    func() uint64
	trust        func(epoch uint64) (*types.RootTrustBaseV1, error)
	fetch        func(ctx context.Context, from peer.ID, epoch uint64) (q3active.Bundle, error)
	verify       func(q3active.Bundle) error
}

// leftAt is the last epoch that dropped this root, and the roots that installed it or a later one, the epoch's own first.
func (c leaveCheck) leftAt() (epoch uint64, successors []peer.ID, err error) {
	for e := c.installed(); e >= c.genesisEpoch; e-- {
		tb, err := c.trust(e)
		if err != nil {
			return 0, nil, q3ServerError{fmt.Errorf("root trust of epoch %d: %w", e, err)}
		}
		var members []peer.ID
		for _, n := range tb.RootNodes {
			id, err := peer.Decode(n.NodeID)
			if err != nil {
				return 0, nil, q3ServerError{err}
			}
			members = append(members, id)
		}
		if !slices.Contains(members, c.self) {
			epoch, successors = e, append(members, successors...)
			continue
		}
		if epoch == 0 {
			return 0, nil, fmt.Errorf("%w: it is a member of epoch %d, the last one it has installed", errNotLeft, e)
		}
		return epoch, successors, nil
	}
	return 0, nil, errors.New("this root was not a member of any epoch")
}

func (c leaveCheck) run(ctx context.Context) (leaveResponse, error) {
	epoch, successors, err := c.leftAt()
	if err != nil {
		return leaveResponse{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, leaveCheckTimeout)
	defer cancel()
	var errs []error
	asked := map[peer.ID]bool{}
	for _, id := range successors {
		if asked[id] || ctx.Err() != nil {
			continue
		}
		asked[id] = true
		// the transport authenticates the peer, so the package comes from this member and not from another old root
		one, done := context.WithTimeout(ctx, leavePeerTimeout)
		b, err := c.fetch(one, id, epoch)
		done()
		if err == nil {
			err = c.verify(b)
		}
		if err == nil {
			return leaveResponse{NodeID: c.self.String(), Epoch: epoch, Server: id.String()}, nil
		}
		errs = append(errs, fmt.Errorf("root %s: %w", id, err))
	}
	return leaveResponse{}, fmt.Errorf("%w: no root of the successor committee serves the verified package of epoch %d yet: %w", errNotLeft, epoch, errors.Join(errs...))
}

// register serves the check to the local operator. It takes longer than the write deadline of the operator server, which it extends for its own answer.
func (c leaveCheck) register(mux *http.ServeMux) {
	check := q3Endpoint(func(ctx context.Context, _ json.RawMessage) (any, error) { return c.run(ctx) })
	mux.HandleFunc("POST "+leavePath, func(w http.ResponseWriter, r *http.Request) {
		_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(leaveCheckTimeout + 5*time.Second))
		check(w, r)
	})
}

// checkStop says on cmd's output that this validator's nodes may be stopped, or returns why not.
func checkStop(cmd *cobra.Command, root, execution string) error {
	if root == "" || execution == "" {
		return fmt.Errorf("%w: --check-stop needs --root-rpc and --execution, this validator's own endpoints", ErrValidator)
	}
	ctx, cancel := context.WithTimeout(cmd.Context(), leaveCheckTimeout+20*time.Second)
	defer cancel()
	var left leaveResponse
	if err := handoffPost(ctx, &http.Client{Timeout: leaveCheckTimeout + 5*time.Second}, root+leavePath, []byte("{}"), &left); err != nil {
		return fmt.Errorf("%w: do not stop the nodes: %w", ErrValidator, err)
	}
	// a certificate of the successor committee, verified with the root trust this validator derived itself: the successors have installed and go on
	uc, err := findLastSignedUC(ctx, ethExecution{url: execution, client: &http.Client{Timeout: 3 * time.Second}}, root, "", 0)
	if err != nil {
		return fmt.Errorf("%w: do not stop the nodes: no verified certificate of root epoch %d: %w", ErrValidator, left.Epoch, err)
	}
	if uc == nil || uc.RootEpoch < left.Epoch {
		return fmt.Errorf("%w: do not stop the nodes: no certificate of root epoch %d or later was seen yet", ErrValidator, left.Epoch)
	}
	_, err = fmt.Fprintf(cmd.OutOrStdout(), "the nodes of root %s can be stopped: it left in epoch %d, root %s serves the verified package of that epoch, and root round %d of epoch %d is certified.\n",
		left.NodeID, left.Epoch, left.Server, uc.RootRound, uc.RootEpoch)
	return err
}
