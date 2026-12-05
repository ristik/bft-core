package consensus

import (
	"bytes"
	"crypto"
	"errors"
	"fmt"

	"github.com/unicitynetwork/bft-core/core/handoff"
	"github.com/unicitynetwork/bft-core/core/handoff/delivery"
	handoffmodel "github.com/unicitynetwork/bft-core/core/handoff/model"
	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	"github.com/unicitynetwork/bft-core/core/quorumweight"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	basetypes "github.com/unicitynetwork/bft-go-base/types"
)

// CheckHandoffCheckpoint is the whole check of the checkpoint in an activation package, and writes nothing. v is what the package's own commit proof was verified
// to prove, and orchestration holds the shard configurations this node has installed before it. The state root that the old committee signed does not cover
// every field an installation takes over (a shard's timeout, say), so the checkpoint is rebuilt here from those configurations, as the installation does it.
//
// Every way into the next epoch runs it before the journal stores the package and before the old epoch's signatures end, whatever the package changes: a stored
// package is what every restart installs, and the journal takes no other one for the same activation. The exit check runs it too, so that a root leaves only
// when a successor serves a package that installs.
//
// trust is the root trust base of an epoch this node has verified. Every shard's last certificate is checked with the one of its own epoch, and
// against the checkpoint's state (storage.ValidateCheckpointResponses), before anything of it is taken over (#1511, astra's rulings 2 and 3).
func CheckHandoffCheckpoint(proof handoff.OldCommitProof, v handoff.VerifiedRecord, head *abdrc.CommittedBlock, orchestration storage.Orchestration,
	trust func(epoch uint64) (*basetypes.RootTrustBaseV1, error)) error {
	if err := checkCheckpointTime(head, proof); err != nil {
		return err
	}
	for i := range head.ShardInfo {
		// the state root does not cover a shard's last response, and what rebuilds the checkpoint reads the record of every certificate
		if si := &head.ShardInfo[i]; si.UC != nil && si.TR == nil {
			return fmt.Errorf("%w: the last certificate of shard %s - %s has no technical record", handoffdelivery.ErrBundle, si.Partition, si.Shard)
		}
	}
	proven := handoffmodel.VerifiedHandoff{RecordID: bytes.Clone(v.RecordID[:]), Root: bytes.Clone(v.StateRoot[:]), ControlDigest: bytes.Clone(v.ControlDigest[:]),
		OrderRound: v.OrderRound, CommitSealRound: v.CommitSealRound, Epoch: v.SignerEpoch, Record: proof.Record}
	if err := (storage.RecoveryHandoffSnapshot{Head: head, Orchestration: orchestration}).VerifyHandoffSnapshot(proven); err != nil {
		return fmt.Errorf("%w: %w", handoffdelivery.ErrBundle, err)
	}
	if err := storage.ValidateCheckpointResponses(head, orchestration); err != nil {
		return fmt.Errorf("%w: %w", handoffdelivery.ErrBundle, err)
	}
	if err := checkCheckpointCertificates(head, v.SignerEpoch, trust); err != nil {
		return fmt.Errorf("%w: %w", handoffdelivery.ErrBundle, err)
	}
	return nil
}

// checkCheckpointCertificates verifies the signature and the paths of every shard's last certificate with the trust base of the root epoch that
// issued it, which is the checkpoint's epoch or an earlier one.
func checkCheckpointCertificates(head *abdrc.CommittedBlock, epoch uint64, trust func(uint64) (*basetypes.RootTrustBaseV1, error)) error {
	if trust == nil {
		return errors.New("no root trust history to verify the shards' certificates with")
	}
	for i := range head.ShardInfo {
		d := &head.ShardInfo[i]
		if d.UC == nil || d.UC.UnicitySeal == nil {
			return fmt.Errorf("shard %s - %s: the last certificate has no seal", d.Partition, d.Shard)
		}
		issued := d.UC.GetRootEpoch()
		if issued > epoch {
			return fmt.Errorf("shard %s - %s: the last certificate is of epoch %d, the checkpoint of epoch %d", d.Partition, d.Shard, issued, epoch)
		}
		tb, err := trust(issued)
		if err != nil {
			return fmt.Errorf("shard %s - %s: the root trust base of epoch %d: %w", d.Partition, d.Shard, issued, err)
		}
		if err := d.UC.Verify(quorumweight.Checked(tb), crypto.SHA256, d.Partition, d.Shard, d.UC.ShardConfHash); err != nil {
			return fmt.Errorf("shard %s - %s: the last certificate: %w", d.Partition, d.Shard, err)
		}
	}
	return nil
}
