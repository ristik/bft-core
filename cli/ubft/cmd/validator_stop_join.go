package cmd

import (
	"context"
	"errors"
	"fmt"

	vrclient "github.com/unicitynetwork/bft-core/evm/registry/client"
	"github.com/unicitynetwork/bft-go-base/types"
)

// Whether this validator's shard node was ever a member's id is not something an endpoint should get to say (#1550). Walking back over the
// configurations the root serves answered it from an unsigned read: a substituted endpoint could fabricate an earlier configuration that lists a
// foreign id and turn a `shard-node` refusal into "safe". The check therefore asks the validator's own join record instead: the VR registration
// `validator apply` wrote binds the root node id and the EVM node id to this validator's identity, and the committees are built from exactly those
// registrations. So an id that is not the registered one (a typo, another node's, a key file the validator did not join with) is refused although
// the certified configuration does not list it - and no amount of claimed history can change that.
//
// The record is read from the public RPC like every other VR read (`validator status` compares the same record with the local keys). It is used as
// a confirmation of the id the decision uses, never as the authority on who is a member: membership is the certificate-bound configuration's.

// stopJoin is one identity's join record: the two node ids the deployment bound to it, and the staged binding when the registry holds one (staged
// ids are the validator's own too: the shard node may be running the key that is installed at the next boundary).
type stopJoin struct {
	ID         uint64 `json:"id"`
	Generation uint64 `json:"generation"`
	RootNodeID string `json:"rootNodeId"`
	EVMNodeID  string `json:"evmNodeId"`
	// Staged is the EVM node id of a staged binding, empty when none is staged.
	Staged string `json:"stagedEvmNodeId,omitempty"`
}

// namesShardNode reports whether the record binds this EVM node id to its identity, installed or staged.
func (j stopJoin) namesShardNode(nodeID string) bool {
	return nodeID != "" && (j.EVMNodeID == nodeID || j.Staged == nodeID)
}

// The two bindings a join record can hold. A staged binding is installed at the next boundary, so the validator may already run its key while the
// committees still list the installed id.
const (
	stopBindingInstalled = "installed"
	stopBindingStaged    = "staged"
)

// stillListed returns the EVM node id of this record that a configuration still lists, and which of the two bindings it is. A configuration that
// lists either one still expects this validator: the staged key is the one the shard node runs with after the boundary, so holding it while the
// committee lists the installed id is the state before that boundary, not a departure (#1550).
func (j *stopJoin) stillListed(conf *types.PartitionDescriptionRecord) (id, form string) {
	if j == nil {
		return "", ""
	}
	if listsShardNode(conf, j.EVMNodeID) {
		return j.EVMNodeID, stopBindingInstalled
	}
	if listsShardNode(conf, j.Staged) {
		return j.Staged, stopBindingStaged
	}
	return "", ""
}

// stopJoinOf is the record of a VR identity view.
func stopJoinOf(id uint64, idn vrclient.IdentityView) stopJoin {
	j := stopJoin{ID: id, Generation: idn.Generation, RootNodeID: idn.Current.RootNodeID, EVMNodeID: idn.Current.EvmNodeID}
	if idn.StagedRef != ([32]byte{}) {
		j.Staged = idn.Staged.EvmNodeID
	}
	return j
}

// stopJoinRecord reads this validator's join record from VR. The identity is the config's (`id`, written by `validator apply` or passed as `--id`);
// without one it is looked up from the operator account, as `validator status` does.
func stopJoinRecord(ctx context.Context, f *validatorFlags) (stopJoin, error) {
	v, err := f.load()
	if err != nil {
		return stopJoin{}, err
	}
	ch, err := v.dialWith(ctx, false, true)
	if err != nil {
		return stopJoin{}, err
	}
	defer ch.close()
	id := v.cfg.ID
	if id == 0 {
		keys, kerr := v.keys()
		if kerr != nil {
			return stopJoin{}, fmt.Errorf("this validator's identity is unknown, so its join record cannot be read (set \"id\" in the config or pass --id): %w", kerr)
		}
		got, ok, err := findID(ctx, v, ch, operatorAddress(keys))
		if err != nil {
			return stopJoin{}, err
		}
		if !ok {
			return stopJoin{}, errors.New("this validator has no identity in VR yet, so it never joined (run `validator apply`)")
		}
		id = got
	}
	idn, err := ch.vr.Identity(ctx, id)
	if err != nil {
		return stopJoin{}, fmt.Errorf("VR identity %d: %w", id, err)
	}
	if !idn.Known() {
		return stopJoin{}, fmt.Errorf("VR has no identity %d, so this validator's join record cannot be read (check \"id\", or run `validator apply`)", id)
	}
	return stopJoinOf(id, idn), nil
}
