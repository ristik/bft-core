package storage

import (
	"bytes"
	"crypto"
	"encoding/binary"
	"fmt"
	"path/filepath"
	"slices"
	"testing"

	p2pcrypto "github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/stretchr/testify/require"
	abcrypto "github.com/unicitynetwork/bft-go-base/crypto"
	"github.com/unicitynetwork/bft-go-base/types"
	"github.com/unicitynetwork/bft-go-base/types/hex"
	"go.etcd.io/bbolt"

	rootregistry "github.com/unicitynetwork/bft-core/core/epoch/rules/registry"
	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
)

// committee is one root epoch's signers and the trust base that verifies them.
type committee struct {
	signers map[string]abcrypto.Signer
	tb      *types.RootTrustBaseV1
}

func newCommittee(t *testing.T, epoch uint64, size int) committee {
	t.Helper()
	c := committee{signers: map[string]abcrypto.Signer{}}
	var nodes []*types.NodeInfo
	for range size {
		signer, err := abcrypto.NewInMemorySecp256K1Signer()
		require.NoError(t, err)
		verifier, err := signer.Verifier()
		require.NoError(t, err)
		raw, err := verifier.MarshalPublicKey()
		require.NoError(t, err)
		pub, err := p2pcrypto.UnmarshalSecp256k1PublicKey(raw)
		require.NoError(t, err)
		id, err := peer.IDFromPublicKey(pub)
		require.NoError(t, err)
		c.signers[id.String()] = signer
		nodes = append(nodes, &types.NodeInfo{NodeID: id.String(), SigKey: raw, Stake: 1})
	}
	tb, err := types.NewTrustBase(5, nodes)
	require.NoError(t, err)
	tb.Epoch = epoch
	c.tb = tb
	return c
}

// certify is the committee's QC for a root block at (epoch, round) whose parent is parent, at time ts: the certificate QC_r an
// observation of that block carries.
func (c committee) certify(t *testing.T, epoch, round, parent, ts uint64) *rctypes.QuorumCert {
	t.Helper()
	vi := &rctypes.RoundInfo{Version: 1, RoundNumber: round, Epoch: epoch, Timestamp: ts, ParentRoundNumber: parent,
		CurrentRootHash: append(make([]byte, 24), byte(round>>8), byte(round), 1, 2, 3, 4, 5, 6)}
	h, err := vi.Hash(crypto.SHA256)
	require.NoError(t, err)
	seal := &types.UnicitySeal{Version: 1, PreviousHash: h}
	qc := &rctypes.QuorumCert{VoteInfo: vi, LedgerCommitInfo: seal, Signatures: map[string]hex.Bytes{}}
	sb, err := seal.SigBytes()
	require.NoError(t, err)
	for id, s := range c.signers {
		sig, err := s.SignBytes(sb)
		require.NoError(t, err)
		qc.Signatures[id] = sig
	}
	return qc
}

// committed is the observation of the committed root block (epoch, round) with parent round parent, certified by c.
func committed(t *testing.T, c committee, epoch, round, parent uint64) ObservationInput {
	t.Helper()
	ts := 1_700_000_000 + round
	return ObservationInput{RootEpoch: epoch, RootRound: round, ParentRound: parent, RootUCTime: ts,
		BlockHash: [32]byte{byte(round >> 8), byte(round), 0xb}, StateRoot: [32]byte{byte(round >> 8), byte(round), 0x5},
		ShardRound: round, QC: c.certify(t, epoch, round, parent, ts)}
}

// verifierOf verifies a QC by the rule of its own epoch: the epoch's trust base, none for an epoch the caller does not authenticate.
func verifierOf(committees ...committee) func(*rctypes.QuorumCert) error {
	return func(qc *rctypes.QuorumCert) error {
		for _, c := range committees {
			if c.tb.Epoch == qc.VoteInfo.Epoch {
				return qc.Verify(c.tb)
			}
		}
		return fmt.Errorf("no trust base for epoch %d", qc.VoteInfo.Epoch)
	}
}

// The committed chain of epoch 1 with two timed-out rounds (522, 523: no block), closed by the activation of epoch 2 whose sealed snapshot
// is S_1 = 525, followed by its outgoing tail (526); then epoch 2, rooted at its anchor (start 530, slot 529), up to the boundary B = 532.
func contiguityChain(t *testing.T) (e1, e2 committee, chain []ObservationInput, rng ReplayRange) {
	e1, e2 = newCommittee(t, 1, 4), newCommittee(t, 2, 4)
	chain = []ObservationInput{
		committed(t, e1, 1, 520, 519),
		committed(t, e1, 1, 521, 520),
		committed(t, e1, 1, 524, 521), // rounds 522 and 523 ended by timeout: 524's certified parent is 521
		committed(t, e1, 1, 525, 524), // S_1, the sealed snapshot of epoch 2's activation
		committed(t, e1, 1, 526, 525), // the outgoing tail: nothing authenticated pins its end
		committed(t, e2, 2, 530, 529), // the first block of epoch 2 is the child of the epoch's anchor
		committed(t, e2, 2, 531, 530),
		committed(t, e2, 2, 532, 531), // the boundary B
	}
	rng = ReplayRange{
		Starts: map[uint64]uint64{2: 530},
		Ends:   map[uint64]SegmentEnd{1: {Round: 525}, 2: {Round: 532}},
		Final:  2,
	}
	return e1, e2, chain, rng
}

func without(in []ObservationInput, rounds ...uint64) []ObservationInput {
	var out []ObservationInput
next:
	for _, o := range in {
		for _, r := range rounds {
			if o.RootRound == r {
				continue next
			}
		}
		out = append(out, o)
	}
	return out
}

func observedRounds(in []ObservationInput) []uint64 {
	var out []uint64
	for _, o := range in {
		out = append(out, o.RootRound)
	}
	return out
}

// Rounds that ended by timeout commit no block: the committed chain skips them by its parent links, and a set that follows those links up
// to the committed ends is accepted. The old epoch's tail is returned as a gap and is not among what may be staged.
func TestReplayRangeFollowsTheParentLinksOverTimeoutRounds(t *testing.T) {
	e1, e2, chain, rng := contiguityChain(t)
	accepted, tails, err := JudgeReplayRange(chain, verifierOf(e1, e2), rng)
	require.NoError(t, err)
	require.Equal(t, []uint64{520, 521, 524, 525, 530, 531, 532}, observedRounds(accepted))
	require.Equal(t, []ReplayGap{{UnverifiedReplay: UnverifiedReplay{FromEpoch: 1, FromRound: 526, ToEpoch: 1, ToRound: 529, Count: 1},
		After: ObservationID{Epoch: 1, Round: 525}}}, tails, "the tail after S_1, to the next epoch's anchor")

	// the gap is the range's, not the source's: a source that supplies none of the tail leaves the same gap
	_, quiet, err := JudgeReplayRange(without(chain, 526), verifierOf(e1, e2), rng)
	require.NoError(t, err)
	require.Equal(t, []ReplayGap{{UnverifiedReplay: UnverifiedReplay{FromEpoch: 1, FromRound: 526, ToEpoch: 1, ToRound: 529},
		After: ObservationID{Epoch: 1, Round: 525}}}, quiet)

	db, err := NewBoltStorage(filepath.Join(t.TempDir(), "rootchain.db"))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, db.Close()) })
	staged, err := db.StageObservations(accepted)
	require.NoError(t, err)
	require.Equal(t, len(accepted), staged)
	got, _, err := db.PendingObservations(16)
	require.NoError(t, err)
	require.Len(t, got, len(accepted))
	for i, o := range got {
		require.Equal(t, accepted[i].RootRound, o.RootRound)
		require.NoError(t, VerifyObservationPosition(o, verifierOf(e1, e2)), "the stored observation keeps its certificate")
	}

	encoded, err := ReplayInputs{Epoch: 2, Round: 532, Inputs: chain}.Encode()
	require.NoError(t, err)
	decoded, err := DecodeReplayInputs(encoded)
	require.NoError(t, err)
	_, _, err = JudgeReplayRange(decoded.Inputs, verifierOf(e1, e2), rng)
	require.NoError(t, err, "the certificates survive the archive encoding")
}

// A set that drops a committed block is refused: the next block's certified parent is the dropped one.
func TestReplayRangeRefusesAnOmittedCommittedBlock(t *testing.T) {
	e1, e2, chain, rng := contiguityChain(t)
	for _, round := range []uint64{521, 524, 525} {
		_, _, err := JudgeReplayRange(without(chain, round), verifierOf(e1, e2), rng)
		require.ErrorIs(t, err, ErrReplayGap, "round %d dropped", round)
	}
}

// The adversarial source: it drops 521 and rewrites 524's parent to 520, so the set's own links look whole. The certificate of 524 says
// its parent is 521, so the set is refused; a certificate made for the rewritten parent is not the committee's.
func TestReplayRangeRefusesARewrittenParentLink(t *testing.T) {
	e1, e2, chain, rng := contiguityChain(t)
	forged := without(chain, 521)
	forged[1].ParentRound = 520
	require.NoError(t, validateReplayInputs(forged), "the forged set is consistent on its own")
	_, _, err := JudgeReplayRange(forged, verifierOf(e1, e2), rng)
	require.ErrorIs(t, err, ErrObservationPosition)

	outsider := newCommittee(t, 1, 4)
	forged[1].QC = outsider.certify(t, 1, 524, 520, forged[1].RootUCTime)
	_, _, err = JudgeReplayRange(forged, verifierOf(e1, e2), rng)
	require.ErrorIs(t, err, ErrObservationPosition, "a certificate for the rewritten parent that the epoch's committee did not sign")

	short := e1
	short.signers = map[string]abcrypto.Signer{}
	for id, s := range e1.signers {
		short.signers[id] = s
		if len(short.signers) == 2 {
			break
		}
	}
	forged[1].QC = short.certify(t, 1, 524, 520, forged[1].RootUCTime)
	_, _, err = JudgeReplayRange(forged, verifierOf(e1, e2), rng)
	require.ErrorIs(t, err, ErrObservationPosition, "two of four members are no quorum")
}

// A certified block the chain did not commit (round 522 certified, then abandoned by a timeout) cannot be inserted: the committed 524 is
// certified as the child of 521, not of 522.
func TestReplayRangeRefusesAnOrphanedCertifiedBlock(t *testing.T) {
	e1, e2, chain, rng := contiguityChain(t)
	orphan := committed(t, e1, 1, 522, 521)
	withOrphan := append(append(append([]ObservationInput{}, chain[:2]...), orphan), chain[2:]...)
	_, _, err := JudgeReplayRange(withOrphan, verifierOf(e1, e2), rng)
	require.ErrorIs(t, err, ErrReplayGap)

	withOrphan[3].ParentRound = 522
	_, _, err = JudgeReplayRange(withOrphan, verifierOf(e1, e2), rng)
	require.ErrorIs(t, err, ErrObservationPosition)
}

// Across an epoch switch the observer's run breaks anyway; the set may not drop the head of the epoch it enters, skip an epoch, or leave
// an old epoch before its committed end.
func TestReplayRangeAcrossAnEpochSwitch(t *testing.T) {
	e1, e2, chain, rng := contiguityChain(t)

	t.Run("the head of the new epoch dropped", func(t *testing.T) {
		_, _, err := JudgeReplayRange(without(chain, 530), verifierOf(e1, e2), rng)
		require.ErrorIs(t, err, ErrReplayGap)
		require.Contains(t, err.Error(), "epoch 2 starts at round 530")
	})
	t.Run("an epoch entered without an authenticated start", func(t *testing.T) {
		r := rng
		r.Starts = nil
		_, _, err := JudgeReplayRange(chain, verifierOf(e1, e2), r)
		require.ErrorIs(t, err, ErrReplayGap)
	})
	t.Run("the new epoch's blocks certified by the old committee", func(t *testing.T) {
		forged := append([]ObservationInput{}, chain...)
		forged[5] = committed(t, e1, 2, 530, 529)
		_, _, err := JudgeReplayRange(forged, verifierOf(e1, e2), rng)
		require.ErrorIs(t, err, ErrObservationPosition)
	})
	t.Run("an epoch with no trust base", func(t *testing.T) {
		_, _, err := JudgeReplayRange(chain, verifierOf(e1), rng)
		require.ErrorIs(t, err, ErrObservationPosition)
	})
	t.Run("an old segment that stops before its committed end", func(t *testing.T) {
		for _, dropped := range [][]uint64{{525, 526}, {524, 525, 526}} {
			_, _, err := JudgeReplayRange(without(chain, dropped...), verifierOf(e1, e2), rng)
			require.ErrorIs(t, err, ErrReplayGap)
			require.Contains(t, err.Error(), "committed end is round 525")
		}
	})
	t.Run("no authenticated end of an old epoch", func(t *testing.T) {
		r := rng
		r.Ends = map[uint64]SegmentEnd{2: rng.Ends[2]}
		_, _, err := JudgeReplayRange(chain, verifierOf(e1, e2), r)
		require.ErrorIs(t, err, ErrReplayGap)
	})
	t.Run("a skipped epoch", func(t *testing.T) {
		e3 := newCommittee(t, 3, 4)
		skipped := append(append([]ObservationInput{}, chain[:5]...), committed(t, e3, 3, 540, 539))
		r := rng
		r.Starts = map[uint64]uint64{2: 530, 3: 540}
		r.Ends = map[uint64]SegmentEnd{1: rng.Ends[1], 2: rng.Ends[2], 3: {Round: 540}}
		r.Final = 3
		_, _, err := JudgeReplayRange(skipped, verifierOf(e1, e2, e3), r)
		require.ErrorIs(t, err, ErrReplayGap)
		require.Contains(t, err.Error(), "steps from epoch 1 to 3")
	})
}

// The end of the range is the authenticated boundary (or installed head) itself: only its position is authenticated, so the set has to
// contain it, and its own certificate proves its parent. A set that stops one committed block earlier is refused even where the shard's
// state did not change between them (a quiet shard repeats its state), and so is a set that ends in an earlier epoch.
func TestReplayRangeEndsAtTheBoundary(t *testing.T) {
	e1, e2, chain, rng := contiguityChain(t)
	quiet := append([]ObservationInput{}, chain...)
	quiet[7].BlockHash, quiet[7].StateRoot = quiet[6].BlockHash, quiet[6].StateRoot // the shard did not advance at 532
	_, _, err := JudgeReplayRange(quiet, verifierOf(e1, e2), rng)
	require.NoError(t, err)
	_, _, err = JudgeReplayRange(quiet[:7], verifierOf(e1, e2), rng)
	require.ErrorIs(t, err, ErrReplayGap, "the repeat at the boundary truncated: its parent is not an authenticated end")
	_, _, err = JudgeReplayRange(chain[:4], verifierOf(e1, e2), rng)
	require.ErrorIs(t, err, ErrReplayGap, "a set that never reaches the final epoch")

	past := append(append([]ObservationInput{}, chain...), committed(t, e2, 2, 533, 532))
	_, _, err = JudgeReplayRange(past, verifierOf(e1, e2), rng)
	require.ErrorIs(t, err, ErrReplayBounds)
}

// The start of the range: a set continuing from a trusted position begins at that position's certified child, any number of timeout rounds
// later; an archive with no trusted predecessor starts where it starts, the observer unprimed.
func TestReplayRangeStart(t *testing.T) {
	e1, e2, chain, rng := contiguityChain(t)
	r := rng
	r.Below = &ObservationID{Epoch: 1, Round: 521}
	_, _, err := JudgeReplayRange(chain[2:], verifierOf(e1, e2), r)
	require.NoError(t, err, "524 is 521's child over the timed-out 522 and 523")
	r.Below = &ObservationID{Epoch: 1, Round: 520}
	_, _, err = JudgeReplayRange(chain[2:], verifierOf(e1, e2), r)
	require.ErrorIs(t, err, ErrReplayGap, "the follower stood at 520: 521 is missing")

	_, _, err = JudgeReplayRange(chain[3:], verifierOf(e1, e2), rng)
	require.NoError(t, err, "an archive starting mid-epoch")
	accepted, tails, err := JudgeReplayRange(chain[4:], verifierOf(e1, e2), rng)
	require.NoError(t, err, "an archive starting inside the old epoch's tail")
	require.Equal(t, []uint64{530, 531, 532}, observedRounds(accepted))
	require.Len(t, tails, 1)

	r.Below = &ObservationID{Epoch: 1, Round: 526}
	_, _, err = JudgeReplayRange(chain[5:], verifierOf(e1, e2), r)
	require.NoError(t, err, "a follower past the old epoch's end enters the next epoch at its head")
	r.Below = &ObservationID{Epoch: 1, Round: 524}
	_, _, err = JudgeReplayRange(chain[5:], verifierOf(e1, e2), r)
	require.ErrorIs(t, err, ErrReplayGap, "the old epoch's end 525 is skipped")
}

// An observation without the certificate of its root block, or with one of another position, proves nothing about its parent; a
// certificate that signs no time proves no time (and is refused before its signatures are checked).
func TestObservationPositionNeedsItsOwnBlocksCertificate(t *testing.T) {
	e1, _, chain, _ := contiguityChain(t)
	o := chain[1]
	o.QC = nil
	require.ErrorIs(t, VerifyObservationPosition(o, verifierOf(e1)), ErrObservationPosition)
	o.QC = chain[0].QC
	require.ErrorIs(t, VerifyObservationPosition(o, verifierOf(e1)), ErrObservationPosition)
	o = chain[1]
	o.RootUCTime++
	require.ErrorIs(t, VerifyObservationPosition(o, verifierOf(e1)), ErrObservationPosition)
	require.ErrorIs(t, VerifyObservationPosition(chain[1], nil), ErrObservationPosition)
	require.NoError(t, VerifyObservationPosition(chain[1], verifierOf(e1)))

	untimed := chain[1]
	untimed.RootUCTime = 0
	untimed.QC = e1.certify(t, 1, 521, 520, 0)
	require.ErrorIs(t, VerifyObservationPosition(untimed, verifierOf(e1)), ErrObservationPosition)
}

// A store an older binary replayed into (foreign replay without the format mark) is legacy: no later replay transaction may write to it, so
// nothing stamps it and clears the classification while its unjudged cursor and sources stay; its VR duty is Missing.
func TestLegacyStoreRefusesForeignReplayAndIsNeverStamped(t *testing.T) {
	_, _, chain, _ := contiguityChain(t)
	db, err := NewBoltStorage(filepath.Join(t.TempDir(), "rootchain.db"))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, db.Close()) })
	require.False(t, db.ReplayLegacy(), "a fresh store")
	raw, err := types.Cbor.Marshal(UnverifiedReplay{FromEpoch: 1, FromRound: 2, ToEpoch: 1, ToRound: 3, Count: 2})
	require.NoError(t, err)
	require.NoError(t, db.db.Update(func(tx *bbolt.Tx) error { return tx.Bucket(bucketMetadata).Put(keyUnverifiedReplay, raw) }), "what an older binary left")
	require.True(t, db.ReplayLegacy())

	_, err = db.StageObservations(chain[:2])
	require.ErrorIs(t, err, ErrLegacyReplay)
	require.ErrorIs(t, db.MarkUnverifiedReplay(UnverifiedReplay{FromEpoch: 1, FromRound: 526, ToEpoch: 1, ToRound: 529}), ErrLegacyReplay)
	require.ErrorIs(t, db.MarkFrozenTail(UnverifiedReplay{FromEpoch: 1, FromRound: 526, ToEpoch: 1, ToRound: 529}), ErrLegacyReplay)
	require.True(t, db.ReplayLegacy(), "never stamped")
	pending, _, err := db.PendingObservations(8)
	require.NoError(t, err)
	require.Empty(t, pending, "nothing staged")

	vr, err := rootregistry.RootState{Backoff: vrBackoffOf(), Acknowledged: [32]byte{0x01}}.Encode()
	require.NoError(t, err)
	got := VRDuty(vr, &VRObservation{Source: &VRSource{Result: [32]byte{0x03}, AnchorRound: 41}, Backlog: ReplayStatus{Legacy: true}})
	require.Equal(t, DutyMissing, got.State)
	require.Contains(t, got.Detail, "re-import into a fresh store")

	fresh, err := NewBoltStorage(filepath.Join(t.TempDir(), "fresh.db"))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, fresh.Close()) })
	require.NoError(t, fresh.MarkUnverifiedReplay(UnverifiedReplay{FromEpoch: 1, FromRound: 526, ToEpoch: 1, ToRound: 529}), "a range with nothing supplied")
	require.NoError(t, fresh.MarkFrozenTail(UnverifiedReplay{FromEpoch: 1, FromRound: 526, ToEpoch: 1, ToRound: 529}))
	require.NoError(t, fresh.MarkFrozenTail(UnverifiedReplay{FromEpoch: 1, FromRound: 526, ToEpoch: 1, ToRound: 529}), "idempotent")
	tails, err := fresh.FrozenTails()
	require.NoError(t, err)
	require.Len(t, tails, 1)
	require.False(t, fresh.ReplayLegacy())
	require.Error(t, fresh.MarkUnverifiedReplay(UnverifiedReplay{FromEpoch: 1, FromRound: 9, ToEpoch: 1, ToRound: 8}))
}

// An old epoch's tail after its accounted sealed snapshot is frozen: it repeats the snapshot's shard state, so it is reported and the VR
// duty can still reach Reconstructed over it, an open intent included. A withheld range (a tail whose snapshot is not accounted for, or
// a range without per-round proof), a missing or mismatched source and an owed witness still keep the duty outstanding.
func TestFrozenTailDoesNotBlockTheVRDuty(t *testing.T) {
	openBackoff := vrBackoffOf()
	openBackoff.LastView = 1
	vr, err := rootregistry.RootState{Backoff: openBackoff, Acknowledged: [32]byte{0x01}, OpenUCTime: 900,
		StagedBody: [32]byte{0x02}, StagedResult: [32]byte{0x03}}.Encode()
	require.NoError(t, err)
	tail := UnverifiedReplay{FromEpoch: 1, FromRound: 526, ToEpoch: 1, ToRound: 529}
	source := func() *VRSource { return &VRSource{Result: [32]byte{0x03}, AnchorRound: 41} }

	got := VRDuty(vr, &VRObservation{Source: source(), Backlog: ReplayStatus{FrozenTails: []UnverifiedReplay{tail}}})
	require.Equal(t, DutyReconstructed, got.State, got.Detail)
	require.Contains(t, got.Detail, "frozen tail [526,529]")

	got = VRDuty(vr, &VRObservation{Source: source(), Backlog: ReplayStatus{Unverified: []UnverifiedReplay{tail}}})
	require.Equal(t, DutyBackfilling, got.State, "a tail whose snapshot is not accounted for is withheld, and blocks")
	got = VRDuty(vr, &VRObservation{Source: source(), Backlog: ReplayStatus{Unverified: []UnverifiedReplay{{FromEpoch: 1, FromRound: 2, ToEpoch: 1, ToRound: 3, Count: 2}},
		FrozenTails: []UnverifiedReplay{tail}}})
	require.Equal(t, DutyBackfilling, got.State, "a missing-proof range blocks whatever tails are frozen")
	got = VRDuty(vr, &VRObservation{Backlog: ReplayStatus{FrozenTails: []UnverifiedReplay{tail}}})
	require.Equal(t, DutyMissing, got.State, "a missing source still blocks")
	got = VRDuty(vr, &VRObservation{Source: &VRSource{Result: [32]byte{0x09}}, Backlog: ReplayStatus{FrozenTails: []UnverifiedReplay{tail}}})
	require.Equal(t, DutyMissing, got.State, "a mismatched source still blocks")
}

// A range that crosses from the follower's own position straight into the next epoch still names the rest of that position's epoch as a
// tail, from the trusted bounds, after the position it continues from.
func TestReplayRangeCrossingFromBelowNamesTheTail(t *testing.T) {
	e1, e2, chain, rng := contiguityChain(t)
	r := rng
	r.Below = &ObservationID{Epoch: 1, Round: 525}
	_, gaps, err := JudgeReplayRange(chain[5:], verifierOf(e1, e2), r)
	require.NoError(t, err)
	require.Equal(t, []ReplayGap{{UnverifiedReplay: UnverifiedReplay{FromEpoch: 1, FromRound: 526, ToEpoch: 1, ToRound: 529},
		After: ObservationID{Epoch: 1, Round: 525}}}, gaps)
}

// A QC jump's gap record is not foreign replay: every root that recovers by a jump writes one, genesis-started voters included, so it never
// makes a store legacy or puts its VR duty on "re-import". Only the records a reconstruction or an import writes are foreign replay, and an old
// suffix record without the format mark is refused before anything is written (review 1591b Round 2: only a checkpoint-started follower that
// still owes reconstruction may be held back).
func TestAJumpGapIsNotForeignReplay(t *testing.T) {
	db, store := suffixStore(t, 40, 60)
	require.False(t, db.ReplayLegacy(), "a jump's gap alone is a root's own history, not foreign replay")
	status, err := store.ReplayStatus(16)
	require.NoError(t, err)
	require.False(t, status.Legacy)

	// what an older binary's reconstruction left: a suffix record without the mark
	raw, err := types.Cbor.Marshal(SuffixReplay{BelowEpoch: 1, Below: 40, ToEpoch: 1, To: 44})
	require.NoError(t, err)
	require.NoError(t, db.db.Update(func(tx *bbolt.Tx) error { return tx.Bucket(bucketMetadata).Put(keySuffixReplay, raw) }))
	require.True(t, db.ReplayLegacy())
	_, err = db.StageSuffixReplay(1, 44, 1, 46, replaySet(1, 45, 46))
	require.ErrorIs(t, err, ErrLegacyReplay)
	require.ErrorIs(t, db.RecordReplayProofGap(ReplayProofGap{FromEpoch: 1, FromRound: 45, ToEpoch: 1, ToRound: 46}), ErrLegacyReplay)
	require.True(t, db.ReplayLegacy(), "never stamped")
}

// A store an older binary wrote replay state into, or started from a checkpoint, never runs: nothing migrates it, and it is re-imported into a
// fresh store. Its queue, cursor and derived sources look like judged ones, and the entries it queued have no QC to judge them by now, so the
// refusal is decided by what only this binary writes: the format mark, set with every follower's entry and before any foreign replay. A
// genesis-started store that never imported or reconstructed anything has none of it and runs as before.
func TestAStoreAnOlderBinaryReplayedIntoRefusesToStart(t *testing.T) {
	open := func(t *testing.T) BoltDB {
		t.Helper()
		db, err := NewBoltStorage(filepath.Join(t.TempDir(), "rootchain.db"))
		require.NoError(t, err)
		t.Cleanup(func() { require.NoError(t, db.Close()) })
		return db
	}
	put := func(t *testing.T, db BoltDB, key, value []byte) {
		t.Helper()
		require.NoError(t, db.db.Update(func(tx *bbolt.Tx) error { return tx.Bucket(bucketMetadata).Put(key, value) }))
	}
	refused := func(t *testing.T, db BoltDB, why string) {
		t.Helper()
		err := db.CheckReplayFormat()
		require.ErrorIs(t, err, ErrLegacyReplay)
		require.Contains(t, err.Error(), "re-import into a fresh store")
		require.Contains(t, err.Error(), why)
		require.True(t, db.ReplayLegacy())
		_, err = db.StageObservations([]ObservationInput{observation(1, 2)})
		require.ErrorIs(t, err, ErrLegacyReplay, "and it takes no foreign replay")
	}

	t.Run("a genesis-started store runs", func(t *testing.T) {
		db := open(t)
		require.NoError(t, db.CheckReplayFormat())
		_, err := db.RecordCheckpointReplayGap(40, 60)
		require.NoError(t, err)
		require.NoError(t, db.CheckReplayFormat(), "a jump's own gap is not foreign replay")
		require.False(t, db.ReplayLegacy())
	})
	t.Run("a follower this binary imports runs", func(t *testing.T) {
		db := open(t)
		require.NoError(t, db.MarkCheckpointImport([32]byte{1}, 3))
		require.NoError(t, db.FinishCheckpointImport())
		require.NoError(t, db.CheckReplayFormat(), "the import marks the follower with the format in the same write")
		require.False(t, db.ReplayLegacy())
		staged, err := db.StageObservations([]ObservationInput{observation(1, 2)})
		require.NoError(t, err)
		require.Equal(t, 1, staged)
		require.NoError(t, db.CheckReplayFormat())
	})
	t.Run("a follower an older binary imported", func(t *testing.T) {
		db := open(t)
		put(t, db, checkpointEntryKey, bytes.Repeat([]byte{1}, 32)) // the entry an older binary bound, without the mark
		refused(t, db, "checkpoint-started store without a replay format mark")
	})
	t.Run("another replay format", func(t *testing.T) {
		db := open(t)
		put(t, db, keyReplayFormat, []byte{2})
		refused(t, db, "replay format 02")
	})
	t.Run("a drained follower a format-3 binary imported and later reconstructed into", func(t *testing.T) {
		// what an intermediate binary left: it bound the follower and staged the whole archive without judging it, the observer drained the
		// queue (a cursor, no entry left), and a later suffix replay stamped format 3 without looking at any of that
		db := open(t)
		require.NoError(t, db.MarkCheckpointImport([32]byte{1}, 3))
		require.NoError(t, db.FinishCheckpointImport())
		in := []ObservationInput{observation(2, 41), observation(2, 42)}
		_, err := db.StageObservations(in)
		require.NoError(t, err)
		for _, o := range in {
			require.NoError(t, db.AckObservation(o.ID(), [32]byte{0x01}))
		}
		pending, cursor, err := db.PendingObservations(8)
		require.NoError(t, err)
		require.Empty(t, pending)
		require.True(t, cursor.Set, "the observer consumed the archive")
		raw, err := types.Cbor.Marshal(SuffixReplay{BelowEpoch: 2, Below: 42, ToEpoch: 2, To: 44})
		require.NoError(t, err)
		put(t, db, keySuffixReplay, raw)
		put(t, db, keyReplayFormat, []byte{3})
		refused(t, db, "replay format 03")
		require.Error(t, db.MarkCheckpointImport([32]byte{1}, 3), "a finished import is not bound again")
		require.ErrorIs(t, db.MarkCheckpointFollower([32]byte{1}), ErrLegacyReplay, "binding the same entry again does not accept it")
	})
	t.Run("foreign replay without the mark", func(t *testing.T) {
		db := open(t)
		raw, err := types.Cbor.Marshal(UnverifiedReplay{FromEpoch: 1, FromRound: 2, ToEpoch: 1, ToRound: 3, Count: 2})
		require.NoError(t, err)
		put(t, db, keyUnverifiedReplay, raw)
		refused(t, db, "foreign replay without a format mark")
	})
	t.Run("an observation queued under a round-only key", func(t *testing.T) {
		roundOnly := binary.BigEndian.AppendUint64(slices.Clone(keyObsPrefix), 7)
		// unmarked: no metadata write stamps it, so it cannot pass at startup later
		db := open(t)
		put(t, db, roundOnly, []byte{0xa0})
		refused(t, db, "round-only key")
		require.ErrorIs(t, db.RecordReplayProofGap(ReplayProofGap{FromEpoch: 1, FromRound: 45, ToEpoch: 1, ToRound: 46}), ErrLegacyReplay)
		require.ErrorIs(t, db.CheckReplayFormat(), ErrLegacyReplay, "still refused: nothing was stamped")
		// marked by this binary, then queued into by an older one: the mark does not hide it
		marked := open(t)
		require.NoError(t, marked.MarkCheckpointImport([32]byte{1}, 3))
		require.NoError(t, marked.FinishCheckpointImport())
		require.NoError(t, marked.CheckReplayFormat())
		put(t, marked, roundOnly, []byte{0xa0})
		refused(t, marked, "round-only key")
	})
}
