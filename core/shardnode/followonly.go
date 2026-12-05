package shardnode

import (
	"context"
	"errors"

	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	"github.com/unicitynetwork/bft-go-base/types"
)

// ErrFollowOnly is returned for every certification request of a node that was made follow-only (Node.SetFollowOnly).
var ErrFollowOnly = errors.New("shardnode: this node only follows: it signs no certification request")

// followOnlyLease is a role that is never active, whatever the published role says. The token keeps naming the published epoch.
type followOnlyLease struct{ published *roleHolder }

func (f followOnlyLease) Lease() (uint64, bool) {
	token, _ := f.published.current()
	return token, false
}

// followOnlySigner is the certification signer of a follow-only node. It holds no key and asks nobody.
type followOnlySigner struct{}

func (followOnlySigner) Sign(context.Context, *types.UnicityCertificate, *certification.TechnicalRecord, *certification.BlockCertificationRequest) (*certification.BlockCertificationRequest, error) {
	return nil, ErrFollowOnly
}

// SetFollowOnly makes this process follow the shard and never act in it: it observes, verifies, executes and commits what is certified, and
// it never builds, publishes, signs or sends a request, whatever role is published, whichever signer is configured, and also when an
// activation names the node. Two separate gates close, and neither can be opened again in this process: the role lease is never active, and
// the one signer every request goes through refuses. Call before Run; SetRole and SetCertificationSigner may come before or after. reason is
// what health reports for as long as the process runs.
func (n *Node) SetFollowOnly(reason string) {
	n.client.setFollowOnly()
	n.round.SetFollowOnly()
	n.health.setFollowOnly(reason)
}

func (c *BFTClient) setFollowOnly() {
	c.followOnly.Store(true)
	c.role.Store(&roleHolder{lease: followOnlyLease{published: c.role.Load()}})
}

// SetFollowOnly is Node.SetFollowOnly for the round: its lease is never active and its signer refuses.
func (r *Round) SetFollowOnly() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.certSigner = followOnlySigner{}
	r.followOnly.Store(true)
	r.role.Store(&roleHolder{lease: followOnlyLease{published: r.role.Load()}})
}

// followOnlyRole is the lease to install for l: l itself, or one that is never active.
func followOnlyRole(followOnly bool, l RoleLease) *roleHolder {
	if followOnly {
		return &roleHolder{lease: followOnlyLease{published: &roleHolder{lease: l}}}
	}
	return &roleHolder{lease: l}
}

// setFollowOnly fixes the voting status of a follow-only node: no later round changes it.
func (h *Health) setFollowOnly(reason string) {
	if h == nil {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.followOnly = reason
}
