package storage

import (
	handoffstate "github.com/unicitynetwork/bft-core/core/handoff/state"
	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
)

// CheckpointView derives a status report at one published commit. The root's block, control and shard input records are immutable
// after execution. The view does not read mutable fields of the tree or expose the root.
type CheckpointView struct {
	store *BlockStore
	root  *ExecutedBlock
	qc    *rctypes.QuorumCert
}

func (x *BlockStore) CheckpointView() CheckpointView {
	tree := x.tree()
	return CheckpointView{store: x, root: tree.committed.Load().root, qc: tree.statusHighQC.Load()}
}

func (v CheckpointView) CommittedPosition() (epoch, round uint64) {
	return v.root.BlockData.Epoch, v.root.GetRound()
}

func (v CheckpointView) HighQC() *rctypes.QuorumCert { return v.qc }

func (v CheckpointView) CommittedControl() (*handoffstate.ControlState, uint64) {
	return committedControl(v.root)
}

func (v CheckpointView) CertifiedEVMHead(frozenParent []byte) (stateRoot, blockHash [32]byte, ok bool) {
	return v.store.certifiedEVMHead(v.root, frozenParent)
}

func (v CheckpointView) CommittedVRQuery() (VRIntentQuery, bool, error) {
	q, _, _, ok, err := v.store.committedVRQueryAt(v.root)
	return q, ok, err
}

func (v CheckpointView) Duties(custody *CustodyFacts, vr *VRObservation) (Duties, error) {
	return v.store.dutiesAt(v.root, custody, vr)
}
