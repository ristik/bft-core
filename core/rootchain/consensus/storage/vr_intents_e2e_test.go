package storage_test

import (
	"crypto"
	"crypto/sha256"
	"github.com/stretchr/testify/require"
	rootregistry "github.com/unicitynetwork/bft-core/core/epoch/rules/registry"
	handoffview "github.com/unicitynetwork/bft-core/core/handoff/view"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"testing"
)

func (f *vxFixture) intentView(round, view uint64) rctypes.PosControl {
	return rctypes.PosControl{Registry: true, Network: vxNetwork, ChainID: f.dep.ChainID, Custody: f.dep.Registry, OrderingEpoch: 1, OrderingRound: round,
		Op: rctypes.OpHandoffView, View: &rctypes.ViewContext{IntentDigest: f.intent, View: view}}
}

// The whole primary handoff through the executor with the derived intent: HandoffView's replay floor from the anchor's UC time, the Freeze
// v5 of the later view's certificate, H with the successor technical record; replay gives identical blocks, and an unavailable source defers execution.
func TestVRHandoffWithTheDerivedIntent(t *testing.T) {
	f := newVXFixture(t)
	f.intents.in.AnchorUCTime = 950
	g := f.genesis()
	_, err := f.exec(g, f.block(g, 11, 959, nil, f.intentView(11, 1)))
	require.ErrorIs(t, err, storage.ErrVRControlRefused, "T(0, 0) = 10 s after openTime(0) = 950")
	wrong := f.intentView(11, 1)
	wrong.View.IntentDigest = [32]byte{7}
	_, err = f.exec(g, f.block(g, 11, 960, nil, wrong))
	require.ErrorIs(t, err, storage.ErrVRControlRefused, "a HandoffView of another intent")
	b1 := f.must(g, f.block(g, 11, 960, nil, f.intentView(11, 1)))
	require.Equal(t, f.intent[:], []byte(rootState(t, b1).Backoff.Intent))

	freeze := f.freezeV5(1)
	prep := f.must(b1, f.block(b1, 12, 961, [][]byte{f.record("prepare", 0, 12).Bytes()}))
	fz := f.must(prep, f.block(prep, 13, 962, [][]byte{f.record("freeze", 0, 13).Bytes(), freeze}))
	require.Equal(t, "endorsed", fz.ShardState.Control.Phase)
	s := rootState(t, fz)
	require.Equal(t, f.r, s.StagedResult)
	require.Equal(t, f.q3.Identity(), s.StagedBody)
	body, _, _, v6, ok := storage.VRRetainedForTest(fz)
	require.True(t, ok)
	require.Equal(t, f.q3.Encode(), body, "the body is derived, never carried")
	require.Equal(t, f.candRaw, v6)
	v6Digest := sha256.Sum256(v6)
	require.Equal(t, v6Digest[:], fz.ShardState.Control.CandidateDigest, "the endorsed state binds the canonical v6 behind the Freeze v5 (#1381)")
	f.candidates.retainFrozen(t, s.StagedBody[:], fz)

	commit := f.record("commit", 0, 14)
	commit.FrozenID = f.record("freeze", 0, 13).FrozenID
	tr, err := storage.ExpectedCommitTRForTest(f.candidates, fz.ShardState.Control, commit, fz.ShardState.States[vxShard])
	require.NoError(t, err)
	fromV6, err := storage.AssignmentSuccessorTRHash(fz.ShardState.States[vxShard], f.candRaw, commit.ActivationRound, crypto.SHA256)
	require.NoError(t, err)
	require.Equal(t, tr, fromV6, "the leader's H over the candidate v6 names the record the executor derives from the retained view")
	commit.SuccessorTRHash = tr
	h := f.must(fz, f.block(fz, 14, 963, [][]byte{commit.Bytes()}))
	require.Equal(t, "committed", h.ShardState.Control.Phase)

	// replay
	again := f.must(f.must(f.must(f.must(g, f.block(g, 11, 960, nil, f.intentView(11, 1))), f.block(b1, 12, 961, [][]byte{f.record("prepare", 0, 12).Bytes()})),
		f.block(prep, 13, 962, [][]byte{f.record("freeze", 0, 13).Bytes(), freeze})), f.block(fz, 14, 963, [][]byte{commit.Bytes()}))
	require.Equal(t, h.RootHash, again.RootHash, "replay is deterministic")

	// a Freeze whose candidate is not the derived intent's is refused even though VR's digests bind it (another authorization chain id)
	c, err := rootregistry.DecodeCandidateV6(f.candRaw)
	require.NoError(t, err)
	c.Authorization.Chain++
	forged, err := c.Encode()
	require.NoError(t, err)
	fv, err := handoffview.DecodeFreezeV5(freeze)
	require.NoError(t, err)
	fv.Candidate, fv.Certificate.Assembly.Candidate = forged, forged
	raw, err := fv.Encode()
	require.NoError(t, err)
	_, err = f.exec(prep, f.block(prep, 13, 962, [][]byte{f.record("freeze", 0, 13).Bytes(), raw}))
	require.ErrorIs(t, err, storage.ErrVRFreeze)

	// an unobserved source is unavailable, never false
	f.intents.err = storage.ErrVRUnavailable
	_, err = f.exec(prep, f.block(prep, 13, 962, [][]byte{f.record("freeze", 0, 13).Bytes(), freeze}))
	require.ErrorIs(t, err, storage.ErrVRUnavailable)
}

// An attempt opened after the source's certifying block anchors the intent at that opening (anchorRound = max(certRootRound,
// attemptOpenRound)): a pre-Freeze Abort at round 12 opens attempt 1 at the end of its block, the derived intent's anchor is round 12 and
// openTime(0) its UC time, and HandoffView(1)'s replay floor counts from there.
func TestVRAttemptOpeningGivesTheNextViewItsReplayFloor(t *testing.T) {
	f := newVXFixture(t)
	g := f.genesis()
	prep := f.must(g, f.block(g, 11, 1_010, [][]byte{f.record("prepare", 0, 11).Bytes()}))
	abort := f.record("abort", 0, 12)
	ab := f.must(prep, f.block(prep, 12, 1_020, [][]byte{abort.Bytes()}))
	s := rootState(t, ab)
	require.EqualValues(t, 1, s.Backoff.Attempt)
	require.EqualValues(t, 12, s.AttemptOpenRound)
	require.EqualValues(t, 1_020, s.AttemptOpenUCTime)
	require.Equal(t, uint64(12), ab.GetRound())
	// The intent authority derives from this block's newly opened attempt.
	f.intents.in.AnchorUCTime = s.AttemptOpenUCTime
	oldIntent := f.intent
	f.intent = sha256.Sum256([]byte("next attempt"))
	require.NotEqual(t, oldIntent, f.intent)
	f.intents.in.Digest = f.intent
	view := f.intentView(13, 1)
	var err error
	_, err = f.exec(ab, f.block(ab, 13, 1_029, nil, view))
	require.ErrorIs(t, err, storage.ErrVRControlRefused, "T(0, 0) = 10 s from openTime(0) = 1020")
	f.must(ab, f.block(ab, 13, 1_030, nil, view))
}
