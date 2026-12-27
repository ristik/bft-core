package service

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/epoch/format"
	"github.com/unicitynetwork/bft-core/core/epoch/runtime"
	assignment "github.com/unicitynetwork/bft-core/core/handoff/assignment"
	"github.com/unicitynetwork/bft-core/core/signingauthority"
	"github.com/unicitynetwork/bft-core/internal/testutils/q3fixture"
	"github.com/unicitynetwork/bft-go-base/types"
)

// The largest legitimate activation a signing authority is handed fits the operator frame. The B1 registry ceiling (16) tests a coupled
// EVM assignment with every possession proof, binding and readiness receipt. The Q3 body ceiling (256) tests the independent root body
// and readiness-receipt bound. Both are carried to the authority, which refuses them here because it has no lineage pin.
func TestTheLargestLegitimateActivationFitsTheOperatorFrame(t *testing.T) {
	for name, members := range map[string]int{"B1 registry ceiling": assignment.B1MaxValidators, "Q3 body ceiling": q3format.MaxMembers} {
		t.Run(name, func(t *testing.T) {
			if members > assignment.B1MaxValidators && testing.Short() {
				t.Skip("a 256-member fixture")
			}
			weights := make([]uint64, members)
			for i := range weights {
				weights[i] = 1
			}
			fx := q3fixture.New(t, q3fixture.Options{Assignment: members <= assignment.B1MaxValidators, Weights: weights})
			raw, err := q3active.EncodeBundle(q3active.Bundle{Envelope: fx.EnvelopeBytes, Snapshot: fx.Snapshot, Candidate: fx.Candidate})
			require.NoError(t, err)
			frame, err := types.Cbor.Marshal(wireRequest{Version: protocolVersion, Op: uint64(opAdvanceWithProof), Credential: make([]byte, CredentialBytes), Payload: raw})
			require.NoError(t, err)
			t.Logf("%d members: bundle %d bytes, frame %d bytes (bound %d)", members, len(raw), len(frame), MaxFrameBytes)
			require.LessOrEqual(t, len(raw), MaxAdvanceProofBytes)
			require.LessOrEqual(t, len(frame), MaxFrameBytes)

			f := newFixture(t)
			_, err = f.operator.AdvanceWithProof(context.Background(), raw)
			require.ErrorIs(t, err, signingauthority.ErrLineageUnverified, "carried to the authority, not refused by the transport")
		})
	}
}
