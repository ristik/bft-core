package cmd

// Direct connections between committee members (#1828). Votes and proposals go straight from one member to another, so a single pair
// that cannot connect slows the whole network while both members otherwise look healthy. The node services know which members they hold
// no connection to (unicity_peers_connected/expected); status, doctor and apply ask them over their loopback RPC, have them try to connect,
// and name the members. Only validator numbers and peer ids are printed, never addresses.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/unicitynetwork/bft-core/evm/registry/client"
	"github.com/unicitynetwork/bft-core/monitoring"
)

// linkGrace is how long a member must have been missing before it is a warning: a restart, its own or this validator's, is not one. A member
// without a recent root signature may be down for everybody and gets longer; it is still warned about, since a certificate holds only a
// quorum of signatures and a distant member can be left out of many in a row.
const (
	linkGrace         = time.Minute
	linkGraceUnsigned = 10 * time.Minute
	// linkSignatureBlocks is how many of the latest blocks are searched for a member's signature.
	linkSignatureBlocks = 64
)

// linkTimeout bounds one node's answer: it dials the missing peers first (monitoring.Peers.Report).
const linkTimeout = 8 * time.Second

var errNoLinkCheck = errors.New("no connection check")

type linkReport struct {
	// Checked and NotChecked name the node services ("root", "shard") that answered and did not.
	Checked    []string      `json:"checked,omitempty"`
	NotChecked []string      `json:"notChecked,omitempty"`
	Missing    []missingLink `json:"missing,omitempty"`
}

// missingLink is a committee member one or both node services have no direct connection to.
type missingLink struct {
	Validator  uint64    `json:"validator,omitempty"` // 0: the registry could not be read
	PeerIDs    []string  `json:"peerIds"`
	Networks   []string  `json:"networks"`
	Since      time.Time `json:"since"`
	RootNodeID string    `json:"rootNodeId,omitempty"`
	// SignedRecently says whether a recent certificate carries the member's root signature, which tells a member that is down from a
	// broken path to it; nil when that could not be read.
	SignedRecently *bool `json:"signedRecently,omitempty"`
}

// linkSources are this validator's own endpoints; an empty one is not asked.
type linkSources struct{ Root, Shard, Execution string }

func (v *loadedValidator) linkSources(rootRPC, executionRPC string) linkSources {
	if rootRPC == "" {
		rootRPC = v.cfg.RootRPC
	}
	if executionRPC == "" {
		executionRPC = v.cfg.ExecutionRPC
	}
	if executionRPC == "" {
		executionRPC = v.cfg.LocalRPC
	}
	return linkSources{Root: rootRPC, Shard: v.cfg.ShardRPC, Execution: executionRPC}
}

func nodePeers(ctx context.Context, base string) ([]monitoring.NetworkPeers, error) {
	ctx, cancel := context.WithTimeout(ctx, linkTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(base, "/")+peersPath+"?dial=1", nil)
	if err != nil {
		return nil, err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return nil, errNoLinkCheck
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("answered %s", resp.Status)
	}
	var out []monitoring.NetworkPeers
	return out, json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&out)
}

// readLinks asks the node services for their missing connections and names the committee members among them. A peer that is no committee
// member (one that has left, while the node has not yet seen it) is left out. nil: no node service is configured.
func readLinks(ctx context.Context, src linkSources, vr *vrclient.Client, committee []vrclient.Member) *linkReport {
	if src.Root == "" && src.Shard == "" {
		return nil
	}
	r := &linkReport{}
	type absent struct {
		network string
		peer    monitoring.MissingPeer
	}
	var missing []absent
	// Errors are not repeated: they would put the address of this validator's own node into output that people share.
	nodes := []struct{ network, url, unset string }{
		{"root", src.Root, "no address of this validator's root node (--root-rpc, or rootRpc in validator.json)"},
		{"shard", src.Shard, "no address of this validator's shard node (shardRpc in validator.json)"},
	}
	answers := make([][]monitoring.NetworkPeers, len(nodes))
	errs := make([]error, len(nodes))
	var wg sync.WaitGroup
	for i, node := range nodes {
		if node.url == "" {
			continue
		}
		wg.Add(1)
		go func() { // both at once: each dials its missing peers first
			defer wg.Done()
			answers[i], errs[i] = nodePeers(ctx, node.url)
		}()
	}
	wg.Wait()
	for i, node := range nodes {
		switch {
		case node.url == "":
			r.NotChecked = append(r.NotChecked, node.network+": "+node.unset)
			continue
		case errors.Is(errs[i], errNoLinkCheck):
			r.NotChecked = append(r.NotChecked, node.network+": the "+node.network+" node has no connection check (an older release)")
			continue
		case errs[i] != nil:
			r.NotChecked = append(r.NotChecked, node.network+": the "+node.network+" node does not answer")
			continue
		}
		r.Checked = append(r.Checked, node.network)
		for _, s := range answers[i] {
			for _, p := range s.Missing {
				missing = append(missing, absent{s.Network, p})
			}
		}
	}
	if len(missing) == 0 {
		return r
	}
	type member struct {
		id   uint64
		root string
	}
	members, complete := map[string]member{}, true
	for _, m := range committee {
		idn, err := vr.Identity(ctx, m.Id)
		if err != nil {
			complete = false
			continue
		}
		who := member{m.Id, idn.Current.RootNodeID}
		members["root/"+idn.Current.RootNodeID], members["shard/"+idn.Current.EvmNodeID] = who, who
	}
	for _, a := range missing {
		who, known := members[a.network+"/"+a.peer.PeerID]
		if !known && complete {
			continue
		}
		i := slices.IndexFunc(r.Missing, func(l missingLink) bool { return known && l.Validator == who.id })
		if i < 0 {
			i = len(r.Missing)
			r.Missing = append(r.Missing, missingLink{Validator: who.id, RootNodeID: who.root, Since: a.peer.Since})
		}
		l := &r.Missing[i]
		l.PeerIDs, l.Networks = append(l.PeerIDs, a.peer.PeerID), append(l.Networks, a.network)
		if a.peer.Since.Before(l.Since) {
			l.Since = a.peer.Since
		}
	}
	slices.SortFunc(r.Missing, func(a, b missingLink) int { return int(a.Validator) - int(b.Validator) }) // #nosec G115 -- small validator numbers
	if src.Root != "" && src.Execution != "" {
		r.readSignatures(ctx, src)
	}
	return r
}

// readSignatures notes for each missing member whether a recent certificate carries its root signature. When no recent certificate can be
// read at all, nothing is said: the absence of a signature would not mean anything.
func (r *linkReport) readSignatures(ctx context.Context, src linkSources) {
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second) // for all members together: status is polled
	defer cancel()
	find := func(signer string) (*signedUCView, error) {
		return findSignedUCWithin(ctx, ethExecution{url: src.Execution, client: &http.Client{Timeout: 3 * time.Second}}, src.Root, signer, 0, nil,
			linkSignatureBlocks)
	}
	if uc, err := find(""); err != nil || uc == nil {
		return
	}
	for i := range r.Missing {
		l := &r.Missing[i]
		if l.RootNodeID == "" || l.shardOnly() {
			continue
		}
		if uc, err := find(l.RootNodeID); err == nil {
			signed := uc != nil
			l.SignedRecently = &signed
		}
	}
}

// shardOnly: only the shard connection is missing, so a root signature says nothing about what cannot be reached.
func (l missingLink) shardOnly() bool { return len(l.Networks) == 1 && l.Networks[0] == "shard" }

// warns: the member has been missing longer than a restart takes, or, when it may be down for everybody, for ten minutes. Before that it is
// information only.
func (l missingLink) warns(now time.Time) bool {
	grace := linkGrace
	if !l.shardOnly() && l.SignedRecently != nil && !*l.SignedRecently {
		grace = linkGraceUnsigned
	}
	return now.Sub(l.Since) >= grace
}

// message is one missing member, for an operator: what is known, and how to tell a member that is down from a broken path.
func (l missingLink) message(now time.Time) string {
	who := "peer " + strings.Join(l.PeerIDs, ", ")
	if l.Validator != 0 {
		who = fmt.Sprintf("validator %d (%s)", l.Validator, who)
	}
	msg := fmt.Sprintf("%s is not reachable from here on the %s network, for %s (since %s). ", who, strings.Join(l.Networks, " and "),
		max(0, now.Sub(l.Since)).Round(time.Second), l.Since.UTC().Format(time.RFC3339))
	switch {
	case l.shardOnly():
		return msg + "Only the shard connection is missing: its shard node may be down, or the path to its shard port blocked. Ask its operator " +
			"whether the shard node runs, and test the port (validator handbook, \"Hosts in one provider subnet\")"
	case l.SignedRecently != nil && *l.SignedRecently:
		return msg + "A recent certificate carries its signature, so it is running: the direct path between your host and it is broken " +
			"(validator handbook, \"Hosts in one provider subnet\")"
	case l.SignedRecently != nil:
		return msg + "No recent certificate carries its signature: it may be down for everybody (not proof, since a certificate holds only a " +
			"quorum of signatures). Ask its operator before looking for a fault on your side"
	}
	signer := l.RootNodeID
	if signer == "" {
		signer = "<its root node id>"
	}
	return msg + "This does not say whether it is down: `ubft validator last-signed-uc --execution <your execution RPC> --root-rpc " +
		"<your root RPC> --signer " + signer + "` prints a recent certificate if it is running, and then the path between you is broken"
}
