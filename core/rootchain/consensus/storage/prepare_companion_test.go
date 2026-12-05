package storage

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"
	handoffstate "github.com/unicitynetwork/bft-core/core/handoff/state"
	"github.com/unicitynetwork/bft-go-base/types"
)

func (f *v3Freeze) prepare() (handoffstate.OrderedHandoffRecord, []byte, *handoffstate.ControlState) {
	idle := &handoffstate.ControlState{Network: 5, Epoch: 1, PredecessorBodyID: make([]byte, 32), Phase: "idle"}
	r := f.record()
	r.Kind, r.FrozenID = "prepare", make([]byte, 32)
	activation, _ := PrepareActivationRound(r.OrderedRound)
	r.ActivationRound = activation
	companion, err := PrepareCompanion(f.rawBody, f.candidate, nil, []byte("receipts"))
	if err != nil {
		panic(err)
	}
	return r, companion, idle
}

// A Prepare in protocol revision 4 is refused for everything in its successor that the Freeze would refuse. Each case differs from the control in
// one thing.
func TestAPrepareIsJudgedLikeItsFreeze(t *testing.T) {
	apply := func(f *v3Freeze, r handoffstate.OrderedHandoffRecord, companion []byte, c *handoffstate.ControlState) error {
		_, err := applyHandoffRecord(c, r.Bytes(), 5, 1, r.OrderedRound, f.auth, companion)
		return err
	}
	f := newV3Freeze(t)
	f.rules.derived = true
	r, companion, idle := f.prepare()
	require.NoError(t, apply(f, r, companion, idle), "the control")
	require.Len(t, f.rules.asked, 1, "the members' readiness is checked")
	require.Equal(t, []byte("receipts"), f.rules.asked[0].receipts)

	for name, tc := range map[string]struct {
		change func(*v3Freeze, *handoffstate.OrderedHandoffRecord, *[]byte)
		want   error
	}{
		"no companion": {func(_ *v3Freeze, _ *handoffstate.OrderedHandoffRecord, c *[]byte) { *c = nil }, ErrPrepareCompanion},
		"a Freeze's companion": {func(f *v3Freeze, r *handoffstate.OrderedHandoffRecord, c *[]byte) {
			*c = f.companion(t, *r, f.tb.RootNodes[0].NodeID)
		}, ErrPrepareCompanion},
		"another body": {func(_ *v3Freeze, r *handoffstate.OrderedHandoffRecord, _ *[]byte) {
			r.NextBodyID = bytes.Repeat([]byte{8}, 32)
		}, ErrFreezeV3Context},
		"another candidate": {func(f *v3Freeze, _ *handoffstate.OrderedHandoffRecord, c *[]byte) {
			*c, _ = PrepareCompanion(f.rawBody, bytes.Repeat([]byte{8}, 32), nil, []byte("receipts"))
		}, ErrFreezeV3Context},
		"a body for another attempt": {func(f *v3Freeze, r *handoffstate.OrderedHandoffRecord, _ *[]byte) {
			f.body.ChangeRecordHash = handoffstate.D4CandidateContextHash(5, f.predec, 1, f.candidate, 7)
			f.rules.bodies[string(f.rawBody)] = f.body
		}, ErrFreezeV3Context},
		"a body that starts after the activation round": {func(f *v3Freeze, r *handoffstate.OrderedHandoffRecord, _ *[]byte) {
			f.body.EarliestActivation = r.ActivationRound + 1
			f.rules.bodies[string(f.rawBody)] = f.body
		}, ErrFreezeV3Body},
		"a body after another epoch": {func(f *v3Freeze, _ *handoffstate.OrderedHandoffRecord, _ *[]byte) {
			f.body.PredecessorHash = bytes.Repeat([]byte{8}, 32)
			f.rules.bodies[string(f.rawBody)] = f.body
		}, ErrFreezeV3Predecessor},
		"the successor check refuses it": {func(f *v3Freeze, _ *handoffstate.OrderedHandoffRecord, _ *[]byte) {
			f.rules.candidateErr = errors.New("refused")
		}, ErrFreezeV3Binding},
		"a member isn't ready": {func(f *v3Freeze, _ *handoffstate.OrderedHandoffRecord, _ *[]byte) {
			f.rules.receiptsErr = errors.New("missing")
		}, ErrFreezeV3Receipts},
	} {
		t.Run(name, func(t *testing.T) {
			f := newV3Freeze(t)
			f.rules.derived = true
			r, companion, idle := f.prepare()
			tc.change(f, &r, &companion)
			err := apply(f, r, companion, idle)
			require.ErrorIs(t, err, ErrHandoffRecord)
			require.ErrorIs(t, err, tc.want)
		})
	}

	// the older revisions order a Prepare for the body's ID alone
	f = newV3Freeze(t)
	r, companion, idle = f.prepare()
	require.NoError(t, apply(f, r, nil, idle))
	require.ErrorIs(t, apply(f, r, companion, idle), ErrPrepareCompanion)
}

func TestAPrepareCompanionHasOneEncoding(t *testing.T) {
	body, digest := []byte("body"), sha256.Sum256([]byte("candidate"))
	raw, err := PrepareCompanion(body, digest[:], []byte("preimage"), []byte("receipts"))
	require.NoError(t, err)
	p, err := parsePrepareCompanion(raw)
	require.NoError(t, err)
	require.Equal(t, body, p.Body)
	require.Equal(t, []byte("preimage"), p.Preimage)

	for name, bad := range map[string][]byte{
		"a byte more":   append(bytes.Clone(raw), 0),
		"a byte less":   raw[:len(raw)-1],
		"over the size": make([]byte, 1<<20+1),
		"another version": func() []byte {
			p := p
			p.Version = 2
			raw, err := types.Cbor.Marshal(p)
			require.NoError(t, err)
			return raw
		}(),
	} {
		_, err := parsePrepareCompanion(bad)
		require.ErrorIs(t, err, ErrPrepareCompanion, name)
	}
	_, err = PrepareCompanion(body, digest[:], nil, nil)
	require.ErrorIs(t, err, ErrPrepareCompanion, "neither a candidate nor readiness")
	_, err = PrepareCompanion(body, digest[:], make([]byte, 1<<20), nil)
	require.ErrorIs(t, err, ErrPrepareCompanion, "a plan that doesn't fit isn't ordered")
}
