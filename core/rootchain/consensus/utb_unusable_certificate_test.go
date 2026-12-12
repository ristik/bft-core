package consensus

import (
	"bytes"
	"maps"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-go-base/types"
	"github.com/unicitynetwork/bft-go-base/types/hex"

	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	drctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/votesig"
)

// surplus is what a faulty leader makes of a certificate: the quorum it has, and an invalid vote of the member that did not sign. The member is the faulty
// root itself, which has the valid raw signature of the entry to go with it.
func (w *utbWorld4) surplus(qc *drctypes.QuorumCert) *drctypes.QuorumCert {
	bad := *qc
	bad.Signatures = maps.Clone(qc.Signatures)
	for _, m := range w.members {
		if _, ok := qc.Signatures[m.ID]; ok {
			continue
		}
		bad.Signatures[m.ID] = bytes.Clone(qc.Signatures[w.members[utbA].ID])
		if qc.UTB != nil {
			sig, err := m.Signer.SignBytes(qc.UTB.Unsigned)
			require.NoError(w.t, err)
			bad.UTB = &drctypes.UTBCertificate{Unsigned: qc.UTB.Unsigned, Signatures: maps.Clone(qc.UTB.Signatures)}
			bad.UTB.Signatures[m.ID] = sig
		}
	}
	require.Greater(w.t, len(bad.Signatures), len(qc.Signatures))
	return &bad
}

// spoil makes every later proposal carry its certificate with the invalid surplus vote, if which says so.
func (w *utbWorld4) spoil(which func(*drctypes.QuorumCert) bool) (spoiled func() int) {
	n := 0
	w.onSend = func(msg any) any {
		p, ok := msg.(*abdrc.ProposalMsg)
		if !ok || len(p.Block.Qc.Signatures) != 3 || !which(p.Block.Qc) { // one that is spoiled already comes again after a timeout
			return msg
		}
		n++
		raw, err := types.Cbor.Marshal(p)
		require.NoError(w.t, err)
		out := &abdrc.ProposalMsg{}
		require.NoError(w.t, types.Cbor.Unmarshal(raw, out))
		out.Block.Qc = w.surplus(out.Block.Qc)
		for _, m := range w.members {
			if m.ID == out.Block.Author {
				require.NoError(w.t, out.Sign(m.Signer))
			}
		}
		return out
	}
	return func() int { return n }
}

// Consensus accepts a certificate of signing scheme 1 with a quorum and an invalid vote besides it, and an installation refuses it. A faulty leader that gives
// every root such a certificate, of the commit of the handoff or of the endorsement, does not leave the roots without a package they can install from.
func TestASurplusInvalidVoteDoesNotSpoilThePackage(t *testing.T) {
	for name, which := range map[string]func(*drctypes.QuorumCert) bool{
		"the commit of the handoff": func(qc *drctypes.QuorumCert) bool { return qc.UTB == nil },
		"the endorsement":           func(qc *drctypes.QuorumCert) bool { return qc.UTB != nil },
	} {
		t.Run(name, func(t *testing.T) {
			w := suffixWorld(t, votesig.SchemeLegacy)
			w.roots[utbF].mute = true // three votes are the quorum, so every certificate has a member without one
			spoiled := w.spoil(which)
			w.requireEndorsed()
			require.NotZero(t, spoiled(), "premise")
			w.trace()
		})
	}
}

// An unusable stored copy is no endorsement, and it is terminal: a certificate that is present and does not verify is this root's own fault, so the
// root neither goes on in the old epoch nor asks its peers for one (#1611). The next certificate of the suffix still takes its place. A usable one stays.
func TestAnUnusableStoredEndorsementIsReplaced(t *testing.T) {
	w := suffixWorld(t, votesig.SchemeLegacy)
	w.requireEndorsed()
	r := w.roots[utbA]
	if r.endorsement() == nil {
		r = w.roots[utbC]
	}
	good := r.endorsement()
	require.NotNil(t, good)
	bad := *good
	bad.Signatures = maps.Clone(good.Signatures)
	for id := range bad.Signatures {
		bad.Signatures[id] = hex.Bytes(bytes.Repeat([]byte{1}, 65))
		break
	}
	require.NoError(t, r.cm.blockStore().StoreHandoffEndorsement(&bad))
	require.ErrorIs(t, r.installable(), ErrQ3CertificateInvalid, "a retained certificate that does not verify is terminal: no peer is asked")
	require.NotErrorIs(t, r.installable(), ErrQ3EvidenceAbsent, "it is not absence")

	high := r.cm.blockStore().GetHighQc().GetRound()
	require.True(t, w.runUntil(func() bool { return r.installable() == nil }), "a later certificate replaces it")
	require.Greater(t, r.cm.blockStore().GetHighQc().GetRound(), high)
	kept := r.endorsement()
	next := r.cm.blockStore().GetHighQc().GetRound() + 2
	require.True(t, w.runUntil(func() bool { return r.cm.blockStore().GetHighQc().GetRound() > next }))
	require.Equal(t, kept, r.endorsement(), "the first usable one is kept")
}
