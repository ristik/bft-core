package consensus

import (
	"context"
	"slices"

	"github.com/unicitynetwork/bft-core/core/logger"
	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
)

// A handoff's final record can be committed late, by rounds at or after the round the next epoch starts at. That commit still certifies the
// shards that were pending in the closing state, with a seal of the old epoch past its end. Such a shard certificate is not sent: shards and
// their consumers hold that the old epoch ends where the new one starts, and the new epoch's first block certifies every shard again.
//
// This limits only the sending of shard certificates. The certificate stays the shard's last response in the committed head, which recovery and
// the checkpoint require, and the proof that commits the record, its endorsement and the certificates inside a checkpoint have no upper bound:
// a late commit must still install the next epoch.

// sealedPastEpochEnd reports whether the certificate's seal is of an epoch that had ended by its round.
func (x *ConsensusManager) sealedPastEpochEnd(cr *certification.CertificationResponse) bool {
	if x.params.NetworkProfileVersion != storage.ProfileHandoff || cr == nil || cr.UC.UnicitySeal == nil {
		return false
	}
	epoch, round := cr.UC.UnicitySeal.Epoch, cr.UC.UnicitySeal.RootChainRoundNumber
	// the successor is installed: its trust base starts at the activation round
	if tb := x.trustBase.Load(); tb != nil && tb.Epoch == epoch+1 && round >= tb.EpochStart {
		return true
	}
	// the record is committed and the successor not installed yet
	record, _, ok := x.blockStore().CommittedHandoff()
	return ok && record.Epoch == epoch && round >= record.ActivationRound
}

// WithholdLateCertificate is asked before a shard certificate leaves the root. It reports whether the certificate must not be sent, and logs and
// counts each one held back.
func (x *ConsensusManager) WithholdLateCertificate(ctx context.Context, cr *certification.CertificationResponse) bool {
	if !x.sealedPastEpochEnd(cr) {
		return false
	}
	x.log.InfoContext(ctx, "shard certificate held back: its seal is at or after the start of the next root epoch", logger.Shard(cr.Partition, cr.Shard),
		"sealEpoch", cr.UC.UnicitySeal.Epoch, "sealRound", cr.UC.UnicitySeal.RootChainRoundNumber)
	if x.withheldCerts != nil {
		x.withheldCerts.Add(ctx, 1)
	}
	return true
}

// sendableCertificates is the commit's certificates without the ones held back.
func (x *ConsensusManager) sendableCertificates(ctx context.Context, certs []*certification.CertificationResponse) []*certification.CertificationResponse {
	return slices.DeleteFunc(slices.Clone(certs), func(cr *certification.CertificationResponse) bool { return x.WithholdLateCertificate(ctx, cr) })
}

// handOverCertificates gives a commit's certificates to the sender, without the ones held back. It reports false when the node is exiting.
func (x *ConsensusManager) handOverCertificates(ctx context.Context, certs []*certification.CertificationResponse) bool {
	certs = x.sendableCertificates(ctx, certs)
	if shouldSendCertificateBatch(x.params.NetworkProfileVersion, certs) {
		select {
		case <-ctx.Done():
			return false
		case x.ucSink <- certs: // trigger update to partition nodes
		}
	}
	return true
}
