package cmd

import (
	"context"
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/epoch/delivery"
	"github.com/unicitynetwork/bft-core/core/epoch/format"
	"github.com/unicitynetwork/bft-core/core/epoch/runtime"
	"github.com/unicitynetwork/bft-core/core/handoff"
	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus"
	"github.com/unicitynetwork/bft-core/internal/testutils/q3fixture"
	"github.com/unicitynetwork/bft-core/internal/testutils/q3process"
)

// Once an epoch is activated the provider serves it from the journal: the manager (nil here, as a root that has moved on holds no live
// evidence for it) is never asked.
func TestTheBundleProviderServesACompletedActivationWithoutTheCommittedTree(t *testing.T) {
	f := q3fixture.New(t, q3fixture.Options{})
	p := q3process.New(t, f)
	rt := p.Start()
	require.NoError(t, rt.Recover(context.Background()))
	require.NoError(t, rt.Activate(context.Background(), p.Bundle()))

	provider := q3BundleProvider{cm: nil, rt: rt}
	b, err := provider.Q3Bundle(context.Background(), f.Claim.Epoch)
	require.NoError(t, err)
	require.NotEmpty(t, b.Envelope)
	require.NotNil(t, b.Snapshot)
}

// fixedEvidence serves fixed activation evidence, as the consensus manager serves its own.
type fixedEvidence struct {
	installed uint64
	link      q3format.Link
	head      *abdrc.CommittedBlock
	candidate []byte
	err       error
}

func (e fixedEvidence) InstalledRootEpoch() uint64 { return e.installed }

func (e fixedEvidence) Q3ActivationEvidence(uint64) (q3format.Link, *abdrc.CommittedBlock, []byte, error) {
	return e.link, e.head, e.candidate, e.err
}

func TestBundleProviderMarksOnlyUncommittedFutureEpochs(t *testing.T) {
	rt := q3process.New(t, q3fixture.New(t, q3fixture.Options{})).Start()
	require.NoError(t, rt.Recover(t.Context()))
	ask := func(epoch uint64, cause error) error {
		p := q3BundleProvider{cm: fixedEvidence{installed: 3, err: cause}, rt: rt}
		_, err := p.Q3Bundle(t.Context(), epoch)
		require.ErrorIs(t, err, cause)
		return err
	}
	pending := ask(4, consensus.ErrQ3NoHandoff)
	require.ErrorIs(t, pending, q3delivery.ErrNotYetCommitted)
	require.Equal(t, q3EvidenceAbsent, classifyQ3Evidence(pending), "the install decision stays the same")
	require.NotErrorIs(t, ask(3, consensus.ErrQ3NoHandoff), q3delivery.ErrNotYetCommitted)
	require.NotErrorIs(t, ask(2, consensus.ErrQ3NoHandoff), q3delivery.ErrNotYetCommitted)
	require.NotErrorIs(t, ask(4, consensus.ErrQ3EvidenceAbsent), q3delivery.ErrNotYetCommitted)
	require.NotErrorIs(t, ask(4, consensus.ErrQ3CommittedRecordInvalid), q3delivery.ErrNotYetCommitted)
	require.ErrorIs(t, ask(2, consensus.ErrQ3NoHandoff), q3delivery.ErrNotRetained)
	require.ErrorIs(t, ask(3, consensus.ErrQ3EvidenceAbsent), q3delivery.ErrNotRetained)
	require.NotErrorIs(t, pending, q3delivery.ErrNotRetained)
	require.NotErrorIs(t, ask(4, consensus.ErrQ3EvidenceAbsent), q3delivery.ErrNotRetained)
	require.NotErrorIs(t, ask(2, consensus.ErrQ3CommittedRecordInvalid), q3delivery.ErrNotRetained)
}

// The in-process switch captures through the provider the root node wires (the manager's own evidence, then BundleFor, which verifies it
// against the history). Own evidence that the history refuses while the bundle is assembled is reported as refused, never as missing, as at
// the stall this distinction was added for; missing evidence stays missing, and a missing endorsement keeps its own wait path.
func TestTheSwitchTellsRefusedOwnEvidenceThroughTheProvider(t *testing.T) {
	f := q3fixture.New(t, q3fixture.Options{})
	forged := q3fixture.New(t, q3fixture.Options{Chain: f, SignedBy: 2}) // the commit below the old threshold
	p := q3process.New(t, f)
	rt := p.Start()
	require.NoError(t, rt.Recover(context.Background()))
	capture := func(holder q3EvidenceHolder) error {
		sw := &consensus.Q3EpochSwitch{Runtime: rt, Bundle: q3BundleProvider{cm: holder, rt: rt}.Q3Bundle}
		_, err := sw.Capture(context.Background(), f.Claim.Epoch)
		return err
	}

	require.NoError(t, capture(fixedEvidence{link: f.Link, head: f.Snapshot, candidate: f.Candidate}), "the honest evidence")

	err := capture(fixedEvidence{link: forged.Link, head: forged.Snapshot, candidate: forged.Candidate})
	require.ErrorIs(t, err, consensus.ErrOwnActivationRefused)
	require.ErrorIs(t, err, q3active.ErrOwnEvidenceRefused, "refused by BundleFor, before any bundle exists")
	require.NotErrorIs(t, err, consensus.ErrNoOwnActivation)

	err = capture(fixedEvidence{err: consensus.ErrNoQ3Evidence})
	require.ErrorIs(t, err, consensus.ErrNoOwnActivation)
	require.NotErrorIs(t, err, consensus.ErrOwnActivationRefused)

	err = capture(fixedEvidence{err: fmt.Errorf("%w: epoch %d: %w", consensus.ErrQ3EvidenceAbsent, f.Claim.Epoch, handoff.ErrNotEndorsed)})
	require.ErrorIs(t, err, handoff.ErrNotEndorsed, "the caller's wait path for the endorsement")
	require.NotErrorIs(t, err, consensus.ErrOwnActivationRefused)
}
