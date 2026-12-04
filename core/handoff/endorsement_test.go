package handoff_test

import (
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-go-base/types"
	"github.com/unicitynetwork/bft-go-base/types/hex"

	"github.com/unicitynetwork/bft-core/core/handoff"
	handoffdelivery "github.com/unicitynetwork/bft-core/core/handoff/delivery"
	handoffstate "github.com/unicitynetwork/bft-core/core/handoff/state"
	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/votesig"
	"github.com/unicitynetwork/bft-core/internal/testutils/handoffbundle"
	"github.com/unicitynetwork/bft-core/internal/testutils/q3fixture"
)

// sixItems is the encoding every proof had before the endorsement certificate existed.
type sixItems struct {
	_           struct{} `cbor:",toarray"`
	Profile     uint64
	Record      handoffstate.OrderedHandoffRecord
	Control     handoffstate.ControlState
	ControlPath *types.UnicityTreeCertificate
	CommitQC    *rctypes.QuorumCert
	OptionalQC  *rctypes.QuorumCert
}

func TestAProofWithoutAnEndorsementCertificateKeepsItsEncoding(t *testing.T) {
	plain, endorsed := handoffbundle.New(t), handoffbundle.New(t)
	handoffbundle.WithUTB(t, endorsed)
	for name, p := range map[string]handoff.OldCommitProof{"no UTB": plain.Proof, "the committing-vote rule": endorsed.Proof} {
		want, err := types.Cbor.Marshal(sixItems{Profile: p.Profile, Record: p.Record, Control: p.Control, ControlPath: p.ControlPath, CommitQC: p.CommitQC, OptionalQC: p.OptionalQC})
		require.NoError(t, err)
		got, err := types.Cbor.Marshal(p)
		require.NoError(t, err)
		require.Equal(t, want, got, name)
		var back handoff.OldCommitProof
		require.NoError(t, types.Cbor.Unmarshal(got, &back))
		require.Nil(t, back.Endorsement, name)
	}

	final, _, _ := handoffbundle.WithUTBFinal(t, handoffbundle.New(t))
	raw, err := types.Cbor.Marshal(final.Proof)
	require.NoError(t, err)
	require.Equal(t, byte(0x87), raw[0])
	var back handoff.OldCommitProof
	require.NoError(t, types.Cbor.Unmarshal(raw, &back))
	again, err := types.Cbor.Marshal(back)
	require.NoError(t, err)
	require.Equal(t, raw, again)
	require.Error(t, types.Cbor.Unmarshal(raw, &sixItems{}), "a decoder of the old form refuses the new one")

	// there is one encoding of a proof without the certificate: not a seventh null
	six, err := types.Cbor.Marshal(plain.Proof)
	require.NoError(t, err)
	require.Error(t, types.Cbor.Unmarshal(append(append([]byte{0x87}, six[1:]...), 0xf6), &back))
}

// In an epoch that endorses final handoffs the two proofs are separate: the first says the handoff is final, and only both activate.
func TestActivationProofNeedsTheLaterEndorsementCertificate(t *testing.T) {
	f, _, successor := handoffbundle.WithUTBFinal(t, handoffbundle.New(t))
	cfg := votesig.Config{Scheme: votesig.SchemeLegacy, Network: uint64(f.Old.NetworkID), UTB: true, UTBFinal: true}

	_, endorsement, err := handoff.VerifyActivationProof(f.Proof, f.Old, cfg)
	require.NoError(t, err)
	require.NoError(t, handoff.CheckEndorsedEntry(endorsement, successor))
	another := *successor
	another.EpochStart++
	require.ErrorIs(t, handoff.CheckEndorsedEntry(endorsement, &another), handoff.ErrProof)

	onlyFinal := f.Proof
	onlyFinal.Endorsement = nil
	_, err = handoff.VerifyOldCommitProofSigning(onlyFinal, f.Old, cfg)
	require.NoError(t, err, "the commit of the handoff is proved without the endorsement")
	_, _, err = handoff.VerifyActivationProof(onlyFinal, f.Old, cfg)
	require.ErrorIs(t, err, handoff.ErrNotEndorsed)
	first := f.Snapshot.ShardInfo[0]
	_, err = handoffdelivery.VerifySigning(handoffdelivery.Bundle{Proof: onlyFinal, Body: f.Body, Snapshot: f.Snapshot}, f.Old, cfg, first.Partition, first.Shard, first.ShardConfHash)
	require.ErrorIs(t, err, handoff.ErrNotEndorsed, "a bundle installs an epoch")
	_, err = handoffdelivery.VerifySigning(handoffdelivery.Bundle{Proof: f.Proof, Body: f.Body, Snapshot: f.Snapshot}, f.Old, cfg, first.Partition, first.Shard, first.ShardConfHash)
	require.NoError(t, err)

	for name, mut := range map[string]func(p *handoff.OldCommitProof){
		"the commit certificate itself as the endorsement": func(p *handoff.OldCommitProof) { p.Endorsement = p.CommitQC },
		"the endorsement in the commit certificate":        func(p *handoff.OldCommitProof) { p.CommitQC.UTB = p.Endorsement.UTB },
		"a later certificate without the endorsement":      func(p *handoff.OldCommitProof) { p.Endorsement.UTB = nil },
		"the envelope of the committing-vote rule":         func(p *handoff.OldCommitProof) { p.Endorsement.Envelope = votesig.EnvelopeUTB },
		"of another state":                                 func(p *handoff.OldCommitProof) { p.Endorsement.VoteInfo.CurrentRootHash = make([]byte, 32) },
		"of another epoch":                                 func(p *handoff.OldCommitProof) { p.Endorsement.VoteInfo.Epoch++ },
		"of the block that commits the handoff": func(p *handoff.OldCommitProof) {
			p.Endorsement.VoteInfo.ParentRoundNumber = p.Record.OrderedRound
		},
		"an endorser that did not vote": func(p *handoff.OldCommitProof) {
			p.Endorsement.UTB.Signatures[f.Nodes[0].PeerConf.ID.String()] = p.Endorsement.UTB.Signatures[f.OldNodes[0].PeerConf.ID.String()]
		},
		"an endorsement below the quorum": func(p *handoff.OldCommitProof) {
			id := f.OldNodes[0].PeerConf.ID.String()
			delete(p.Endorsement.UTB.Signatures, id)
			delete(p.Endorsement.Signatures, id)
		},
		"one invalid endorsement among a quorum": func(p *handoff.OldCommitProof) {
			p.Endorsement.UTB.Signatures[f.OldNodes[1].PeerConf.ID.String()] = p.Endorsement.UTB.Signatures[f.OldNodes[0].PeerConf.ID.String()]
		},
	} {
		raw, err := types.Cbor.Marshal(f.Proof)
		require.NoError(t, err)
		var p handoff.OldCommitProof
		require.NoError(t, types.Cbor.Unmarshal(raw, &p))
		mut(&p)
		_, _, err = handoff.VerifyActivationProof(p, f.Old, cfg)
		require.ErrorIs(t, err, handoff.ErrProof, name)
	}

	// an epoch of another rule accepts neither the certificates of this one nor a second certificate
	legacy := handoffbundle.New(t)
	legacyCfg := votesig.Config{Scheme: votesig.SchemeLegacy, Network: uint64(f.Old.NetworkID)}
	withSecond := legacy.Proof
	withSecond.Endorsement = &rctypes.QuorumCert{UTB: &rctypes.UTBCertificate{Signatures: map[string]hex.Bytes{}}}
	_, _, err = handoff.VerifyActivationProof(withSecond, legacy.Old, legacyCfg)
	require.ErrorIs(t, err, votesig.ErrUTB)
	committing := cfg
	committing.UTBFinal = false
	_, _, err = handoff.VerifyActivationProof(f.Proof, f.Old, committing)
	require.ErrorIs(t, err, handoff.ErrProof)
}

// Both signing schemes: epoch 1 of a Q3 chain signs with scheme 1, epoch 2 with scheme 2 and unequal weights.
func TestActivationProofOfAQ3ChainInBothSchemes(t *testing.T) {
	first := q3fixture.New(t, q3fixture.Options{UTBFinal: true})
	h, err := first.NewHistory(t).VerifyEnvelope(first.Envelope)
	require.NoError(t, err)
	second := q3fixture.New(t, q3fixture.Options{After: first})
	for _, f := range []*q3fixture.Fixture{first, second} {
		old, err := h.ForEpoch(f.Claim.Epoch - 1)
		require.NoError(t, err)
		cfg, err := h.Signing(old.Epoch())
		require.NoError(t, err)
		require.True(t, cfg.UTBFinal)
		_, e, err := handoff.VerifyActivationProof(f.Proof, old.Projection(), cfg)
		require.NoError(t, err, "scheme %d", cfg.Scheme)
		require.NotNil(t, e)
		p := f.Proof
		p.Endorsement = nil
		_, _, err = handoff.VerifyActivationProof(p, old.Projection(), cfg)
		require.ErrorIs(t, err, handoff.ErrNotEndorsed, "scheme %d", cfg.Scheme)
	}
}
