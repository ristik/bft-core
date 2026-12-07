package cmd

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/unicitynetwork/bft-go-base/types"
)

// The leaving answer is only useful if no endpoint can mint it. `--check-stop` therefore derives every trust base it uses from a file the
// operator installed, and checks each later epoch against the signatures of the committee before it: a substituted endpoint cannot move the
// chain past the first link, and the certificate and the departing answer are verified with what this validator derived, not with what the
// endpoint handed over.

const (
	// stopTrustPage bounds one request for a page of the served trust base chain (the response is bounded as well).
	stopTrustPage = 64
	// stopTrustBytes bounds a page's response.
	stopTrustBytes = 1 << 20
)

// stopTrust is the trust base of each epoch, derived from the installed one. `Get` is safe for concurrent use by the reads of one check only,
// which run in sequence.
type stopTrust struct {
	pin   *types.RootTrustBaseV1
	fetch func(ctx context.Context, from, to uint64) ([]*types.RootTrustBaseV1, error)
	got   map[uint64]*types.RootTrustBaseV1
	tip   uint64 // the highest epoch verified so far
}

func newStopTrust(pin *types.RootTrustBaseV1, fetch func(context.Context, uint64, uint64) ([]*types.RootTrustBaseV1, error)) *stopTrust {
	return &stopTrust{pin: pin, fetch: fetch, got: map[uint64]*types.RootTrustBaseV1{pin.Epoch: pin}, tip: pin.Epoch}
}

// Get is the trust base of one epoch: the installed file itself, or a rung that verified as the successor of the rung before it. An epoch
// older than the installed file is refused rather than fetched: the file is where the operator's own knowledge starts.
func (c *stopTrust) Get(ctx context.Context, epoch uint64) (*types.RootTrustBaseV1, error) {
	if tb, ok := c.got[epoch]; ok {
		return tb, nil
	}
	if epoch < c.pin.Epoch {
		return nil, fmt.Errorf("root epoch %d is older than the installed trust base file (epoch %d)", epoch, c.pin.Epoch)
	}
	prev := c.got[c.tip]
	for c.tip < epoch {
		to := min(epoch, c.tip+stopTrustPage)
		rungs, err := c.fetch(ctx, c.tip+1, to)
		if err != nil {
			return nil, fmt.Errorf("the served trust base chain of epochs %d-%d: %w", c.tip+1, to, err)
		}
		if len(rungs) != int(to-c.tip) {
			return nil, fmt.Errorf("the served chain has %d trust bases for epochs %d-%d", len(rungs), c.tip+1, to)
		}
		for _, rung := range rungs {
			if rung == nil || rung.Epoch != c.tip+1 {
				return nil, fmt.Errorf("the served chain is not consecutive at epoch %d", c.tip+1)
			}
			if err := rung.Verify(prev); err != nil {
				return nil, fmt.Errorf("the served trust base of epoch %d is not the successor of epoch %d: %w", rung.Epoch, c.tip, err)
			}
			c.got[rung.Epoch] = rung
			prev, c.tip = rung, rung.Epoch
		}
	}
	return c.got[epoch], nil
}

// member reports whether the verified trust base of an epoch lists a root node id.
func (c *stopTrust) member(ctx context.Context, epoch uint64, nodeID string) (bool, error) {
	tb, err := c.Get(ctx, epoch)
	if err != nil {
		return false, err
	}
	for _, n := range tb.RootNodes {
		if n != nil && n.NodeID == nodeID {
			return true, nil
		}
	}
	return false, nil
}

// stopDeparture is the root half of "this validator is out of the committee", derived rather than believed: the leave check names an epoch,
// and the installed chain has to confirm it from both sides - this root is in the committee of the epoch before, and not in the epoch's. A
// mistyped, stale or substituted answer therefore cannot produce "safe": an epoch before the real departure fails the first test, an epoch
// after it fails the second, and a chain that still lists the root is reported as a member.
func stopDeparture(ctx context.Context, trust *stopTrust, rootNodeID string, hint uint64) (uint64, error) {
	if rootNodeID == "" {
		return 0, fmt.Errorf("this validator's root node id could not be read from its own keys")
	}
	if hint == 0 {
		return 0, fmt.Errorf("%w: the leave check named no epoch without this root", errNotLeft)
	}
	before := hint - 1
	if before == 0 {
		before = hint // there is no epoch 0: then the chain is asked to list this root in the epoch it supposedly left
	}
	listedBefore, err := trust.member(ctx, before, rootNodeID)
	if err != nil {
		return 0, err
	}
	listed, err := trust.member(ctx, hint, rootNodeID)
	if err != nil {
		return 0, err
	}
	switch {
	case listedBefore && !listed:
		return hint, nil
	case !listedBefore && !listed:
		return 0, fmt.Errorf("the installed trust base chain does not list this root %s in epoch %d either, so the departure the leave check names (%d) is not confirmed",
			rootNodeID, before, hint)
	case listedBefore && listed:
		return 0, fmt.Errorf("%w: the installed trust base chain still lists this root %s in epoch %d, the epoch the leave check names", errNotLeft, rootNodeID, hint)
	default: // not listed before either: a leave check that points at an epoch before the departure would do this
		return 0, fmt.Errorf("the installed trust base chain already does not list this root %s in epoch %d, so the departure is earlier than the leave check says (%d)",
			rootNodeID, before, hint)
	}
}

// fetchTrustBaseChain is the paged read of the trust base chain this validator's own root serves. The bytes carry no authority: `stopTrust`
// verifies every rung from the installed file.
func fetchTrustBaseChain(root string, client *http.Client) func(context.Context, uint64, uint64) ([]*types.RootTrustBaseV1, error) {
	return func(ctx context.Context, from, to uint64) ([]*types.RootTrustBaseV1, error) {
		url := fmt.Sprintf("%s/api/v1/trustbases?from=%d&to=%d", root, from, to)
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err != nil {
			return nil, err
		}
		resp, err := client.Do(req)
		if err != nil {
			return nil, err
		}
		defer func() { _ = resp.Body.Close() }()
		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("%s: %s", url, resp.Status)
		}
		raw, err := io.ReadAll(io.LimitReader(resp.Body, stopTrustBytes+1))
		if err != nil {
			return nil, err
		}
		if len(raw) > stopTrustBytes {
			return nil, fmt.Errorf("the trust base chain of epochs %d-%d exceeds %d bytes: install a newer trust base file (--trust-base) so the check starts closer to the epoch it verifies",
				from, to, stopTrustBytes)
		}
		var out TrustBasesResponse
		if err := types.Cbor.Unmarshal(raw, &out); err != nil {
			return nil, fmt.Errorf("decoding the trust base chain of epochs %d-%d: %w", from, to, err)
		}
		return out.TrustBases, nil
	}
}

// stopTrustFrom is the chain a check uses: the operator's installed trust base file, and the pages this validator's own root serves.
func stopTrustFrom(pin *types.RootTrustBaseV1, root string) *stopTrust {
	return newStopTrust(pin, fetchTrustBaseChain(root, &http.Client{Timeout: 10 * time.Second}))
}
