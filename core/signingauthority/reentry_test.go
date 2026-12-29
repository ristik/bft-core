package signingauthority

import (
	"bytes"
	"context"
	"crypto"
	"crypto/sha256"
	"encoding/binary"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/continuity"
	epochtrust "github.com/unicitynetwork/bft-core/core/epoch/trust"
	"github.com/unicitynetwork/bft-core/core/handoff"
	assignment "github.com/unicitynetwork/bft-core/core/handoff/assignment"
	handoffstate "github.com/unicitynetwork/bft-core/core/handoff/state"
	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	possign "github.com/unicitynetwork/bft-core/core/signingauthority/possession"
	vrregistration "github.com/unicitynetwork/bft-core/core/signingauthority/registration"
	"github.com/unicitynetwork/bft-core/internal/testutils/nodeid"
	"github.com/unicitynetwork/bft-core/internal/testutils/q3fixture"

	testcertificates "github.com/unicitynetwork/bft-core/internal/testutils/certificates"
	abcrypto "github.com/unicitynetwork/bft-go-base/crypto"
	"github.com/unicitynetwork/bft-go-base/types"
)

func recoveryFixture(t *testing.T, primary *q3fixture.Fixture, acknowledged bool, edit func(*assignment.Candidate)) *q3fixture.Fixture {
	t.Helper()
	_, installed, err := activatedOf(primary)
	require.NoError(t, err)
	state, err := storage.NewShardInfo(installed, crypto.SHA256, primary.Identities)
	require.NoError(t, err)
	if acknowledged {
		state.IR.Epoch = installed.Epoch
	} else {
		state.IR.Epoch = primary.ShardConf.Epoch
	}
	base, err := epochtrust.PDRHash(primary.ShardConf)
	require.NoError(t, err)
	record := primary.History.Tip()
	handoff, _, ok := record.Handoff()
	require.True(t, ok)
	chain, err := handoffstate.ChainCommit(primary.Body.Epoch-1, primary.ShardConf.Epoch, base[:], [][]byte{handoff.RecordID})
	require.NoError(t, err)
	return q3fixture.New(t, q3fixture.Options{After: primary, Assignment: true, Recovery: true, Installed: installed, ShardState: state, MutateCandidate: func(c *assignment.Candidate) {
		c.Supersedes = &assignment.Supersession{SupersededH: handoff.RecordID, BaseRootEpoch: primary.Body.Epoch - 1,
			BaseShardEpoch: primary.ShardConf.Epoch, BaseActiveHash: base[:], ChainLen: 1, ChainCommitment: chain[:]}
		if edit != nil {
			edit(c)
		}
	}})
}

func TestVerifiedRecoveryReentersAnExcludedAuthority(t *testing.T) {
	ctx := context.Background()
	primary := q3fixture.New(t, q3fixture.Options{Assignment: true, UTBFinal: true})
	_, dropped := keptAndDropped(t, primary)
	recovery := recoveryFixture(t, primary, false, nil)
	a := proofAuthority(t, primary, dropped)
	oldSession, err := a.ReplaceSession()
	require.NoError(t, err)
	old := a.Enrollment()
	a.irAckSeen = true
	a.rec = record{scopeVersion: a.scopeVersion, reserved: 41, unsigned: []byte{1}, digest: sha256.Sum256([]byte{1}), authorizationID: []byte{2}}

	res, err := a.AdvanceWithProof(ctx, bundleOf(t, primary))
	require.NoError(t, err)
	require.True(t, res.Retired)
	_, err = a.ReplaceSession()
	require.ErrorIs(t, err, ErrRetired)
	require.ErrorIs(t, a.Sign(oldSession), ErrFenced)

	replayed, err := a.AdvanceWithProof(ctx, bundleOf(t, primary))
	require.NoError(t, err)
	require.True(t, replayed.Replay && replayed.Retired)

	// An untrusted relay can't consume the recovery by withholding its candidate.
	_, err = a.AdvanceWithProof(ctx, bundleWith(t, recovery, recovery.Snapshot, nil))
	require.ErrorIs(t, err, ErrLineageUnverified)
	require.Equal(t, uint64(2), a.Status().LineageEpoch)

	res, err = a.AdvanceWithProof(ctx, bundleOf(t, recovery))
	require.NoError(t, err)
	require.Equal(t, uint64(3), res.LineageEpoch)
	require.True(t, res.Advanced, "the verified recovery restored the excluded identity")
	require.False(t, res.Retired)
	require.Equal(t, old.ShardEpoch+2, res.ShardEpoch)
	require.True(t, a.irBaseKnown)
	require.Equal(t, old.ShardEpoch, a.irBase)
	require.False(t, a.Status().SessionIssued)
	require.Equal(t, uint64(41), a.rec.reserved)
	require.ErrorIs(t, a.Sign(oldSession), ErrFenced)
	_, err = a.ReplaceSession()
	require.NoError(t, err)
	active := a.Status()
	for _, f := range []*q3fixture.Fixture{primary, recovery} {
		res, err := a.AdvanceWithProof(ctx, bundleOf(t, f))
		require.NoError(t, err)
		require.True(t, res.Replay)
		require.False(t, res.Advanced || res.Retired)
		require.Equal(t, active.Generation, a.Status().Generation)
		require.True(t, a.Status().SessionIssued)
	}
}

func TestExclusionRecoveryEligibilityEndsAtTheNextActivation(t *testing.T) {
	ctx := context.Background()
	primary := q3fixture.New(t, q3fixture.Options{Assignment: true})
	_, dropped := keptAndDropped(t, primary)
	a := proofAuthority(t, primary, dropped)
	_, err := a.AdvanceWithProof(ctx, bundleOf(t, primary))
	require.NoError(t, err)
	require.NotNil(t, a.recovery)

	_, installed, err := activatedOf(primary)
	require.NoError(t, err)
	rootOnly := q3fixture.New(t, q3fixture.Options{After: primary, Installed: installed})
	res, err := a.AdvanceWithProof(ctx, bundleOf(t, rootOnly))
	require.NoError(t, err)
	require.True(t, res.Retired)
	require.False(t, res.Advanced)
	require.Nil(t, a.recovery)
	_, err = a.ReplaceSession()
	require.ErrorIs(t, err, ErrRetired)
}

func TestExcludedAuthorityRefusesNonmatchingRecovery(t *testing.T) {
	for _, tc := range []struct {
		name         string
		acknowledged bool
		edit         func(*assignment.Candidate)
		lineageError bool
	}{
		{name: "the primary acknowledged", acknowledged: true},
		{name: "different authorization", lineageError: true, edit: func(c *assignment.Candidate) {
			auth := *c.Authorization
			auth.ResultID = bytes.Clone(auth.ResultID)
			auth.ResultID[0] ^= 1
			c.Authorization = &auth
		}},
		{name: "different replaced assignment", lineageError: true, edit: func(c *assignment.Candidate) {
			c.ReplacedAssignment[0] ^= 1
		}},
		{name: "different committed handoff", edit: func(c *assignment.Candidate) {
			c.Supersedes.SupersededH = bytes.Clone(c.Supersedes.SupersededH)
			c.Supersedes.SupersededH[0] ^= 1
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			primary := q3fixture.New(t, q3fixture.Options{Assignment: true})
			_, dropped := keptAndDropped(t, primary)
			a := proofAuthority(t, primary, dropped, WithUncheckedAdvance())
			_, err := a.AdvanceWithProof(ctx, bundleOf(t, primary))
			require.NoError(t, err)
			recovery := recoveryFixture(t, primary, tc.acknowledged, tc.edit)
			res, err := a.AdvanceWithProof(ctx, bundleOf(t, recovery))
			if tc.lineageError {
				require.ErrorIs(t, err, ErrLineageUnverified)
				require.Equal(t, uint64(2), a.Status().LineageEpoch)
			} else {
				require.NoError(t, err)
				require.Equal(t, uint64(3), res.LineageEpoch)
				require.False(t, res.Advanced)
			}
			require.True(t, a.Status().Retired)
			require.Equal(t, uint64(1), a.Status().RootEpoch)
			_, err = a.ReplaceSession()
			require.ErrorIs(t, err, ErrRetired)
			require.ErrorIs(t, a.AdvanceEpoch(ctx, recovery.Successor, primary.History.Tip().Projection()), ErrRetired)
		})
	}
}

// governedRemoval is an election of the governed profile that drops one member for the given reason, and the index of that member.
func governedRemoval(t *testing.T, reason continuity.Departure, edit func(*assignment.Candidate)) (*q3fixture.Fixture, int, assignment.Identity) {
	t.Helper()
	f := q3fixture.New(t, q3fixture.Options{Assignment: true, Governed: true, Weights: []uint64{20, 20, 20, 20}, Departed: reason, MutateCandidate: edit})
	_, dropped := keptAndDropped(t, f)
	i := slices.IndexFunc(f.Incumbent, func(id assignment.Identity) bool { return id.EVMNodeID == f.ShardConf.Validators[dropped].NodeID })
	require.GreaterOrEqual(t, i, 0)
	return f, dropped, f.Incumbent[i]
}

// electedAgain is the ordinary handoff after prev, which replaces one member of prev by a newcomer: seat (nil: any).
func electedAgain(t *testing.T, prev *q3fixture.Fixture, seat *assignment.Identity) *q3fixture.Fixture {
	t.Helper()
	_, installed, err := activatedOf(prev)
	require.NoError(t, err)
	state, err := storage.NewShardInfo(installed, crypto.SHA256, prev.Identities)
	require.NoError(t, err)
	state.IR.Epoch = installed.Epoch
	return q3fixture.New(t, q3fixture.Options{After: prev, Assignment: true, Weights: []uint64{20, 20, 20, 20}, SignedBy: 3, Installed: installed, ShardState: state, MutateCandidate: func(c *assignment.Candidate) {
		if seat != nil {
			seatNewcomer(t, c, *seat)
		}
	}})
}

// seatNewcomer makes the one identity the candidate adds to its incumbents seat, with its node and key.
func seatNewcomer(t *testing.T, c *assignment.Candidate, seat assignment.Identity) {
	t.Helper()
	n := slices.IndexFunc(c.Identities, func(id assignment.Identity) bool {
		return !slices.ContainsFunc(c.Authorization.K, func(k assignment.Identity) bool { return bytes.Equal(k.StakingID, id.StakingID) })
	})
	require.GreaterOrEqual(t, n, 0)
	id := &c.Identities[n]
	var succ types.PartitionDescriptionRecord
	require.NoError(t, types.Cbor.Unmarshal(c.Assignment, &succ))
	for i, v := range succ.Validators {
		if v.NodeID == id.EVMNodeID {
			succ.Validators[i] = &types.NodeInfo{NodeID: seat.EVMNodeID, SigKey: seat.EVMKey, Stake: v.Stake}
		}
	}
	for i := range c.Bindings {
		if c.Bindings[i].EVMNodeID == id.EVMNodeID {
			c.Bindings[i].EVMNodeID = seat.EVMNodeID
		}
	}
	slices.SortFunc(succ.Validators, func(a, b *types.NodeInfo) int { return strings.Compare(a.NodeID, b.NodeID) })
	id.StakingID, id.EVMNodeID, id.EVMKey = bytes.Clone(seat.StakingID), seat.EVMNodeID, bytes.Clone(seat.EVMKey)
	slices.SortFunc(c.Identities, func(a, b assignment.Identity) int { return bytes.Compare(a.StakingID, b.StakingID) })
	var err error
	c.Assignment, err = types.Cbor.Marshal(&succ)
	require.NoError(t, err)
}

// A validator that an acknowledged election left out keeps its authority: when a later election names it with the same key, the authority
// signs in that configuration again, as often as that happens. Until then it stays fenced, and nothing of the signing record is forgotten.
func TestAnExcludedAuthorityReturnsWhenElectedAgain(t *testing.T) {
	ctx := context.Background()
	removal, dropped, self := governedRemoval(t, 0, nil)
	without := electedAgain(t, removal, nil)
	back := electedAgain(t, without, &self)

	a := proofAuthority(t, removal, dropped)
	oldSession, err := a.ReplaceSession()
	require.NoError(t, err)
	old := a.Enrollment()
	a.irAckSeen = true
	a.rec = record{scopeVersion: a.scopeVersion, reserved: 41, unsigned: []byte{1}, digest: sha256.Sum256([]byte{1}), authorizationID: []byte{2}}
	for _, f := range []*q3fixture.Fixture{removal, without} {
		res, err := a.AdvanceWithProof(ctx, bundleOf(t, f))
		require.NoError(t, err)
		require.True(t, res.Retired)
		require.False(t, res.Advanced)
		_, err = a.ReplaceSession()
		require.ErrorIs(t, err, ErrRetired)
	}

	// a relay that withholds the candidate cannot move the lineage past the return
	_, err = a.AdvanceWithProof(ctx, bundleWith(t, back, back.Snapshot, nil))
	require.ErrorIs(t, err, ErrLineageUnverified)
	require.Equal(t, uint64(3), a.Status().LineageEpoch)

	res, err := a.AdvanceWithProof(ctx, bundleOf(t, back))
	require.NoError(t, err)
	require.True(t, res.Advanced)
	require.False(t, res.Retired || a.Status().Retired)
	_, conf, err := activatedOf(back)
	require.NoError(t, err)
	hash, err := conf.Hash(crypto.SHA256)
	require.NoError(t, err)
	require.Equal(t, hash, a.Enrollment().ShardConfHash)
	require.Equal(t, old.ShardEpoch+3, res.ShardEpoch)
	require.Equal(t, uint64(41), a.rec.reserved, "the high-water record is kept")
	require.False(t, a.irAckSeen)
	require.Equal(t, old.ShardEpoch, a.irBase)
	require.ErrorIs(t, a.Sign(oldSession), ErrFenced)
	require.False(t, a.Status().SessionIssued, "the next session is the operator's to issue")
	signsAfter(t, a, back, 41)

	// and out and back once more
	outAgain := electedAgain(t, back, nil)
	res, err = a.AdvanceWithProof(ctx, bundleOf(t, outAgain))
	require.NoError(t, err)
	require.True(t, res.Retired)
	_, err = a.ReplaceSession()
	require.ErrorIs(t, err, ErrRetired)
	backAgain := electedAgain(t, outAgain, &self)
	res, err = a.AdvanceWithProof(ctx, bundleOf(t, backAgain))
	require.NoError(t, err)
	require.True(t, res.Advanced)
	signsAfter(t, a, backAgain, 42)
}

// signsAfter reserves and signs the round after high in the committee f elected; the round of the kept record stays closed.
func signsAfter(t *testing.T, a *Authority, f *q3fixture.Fixture, high uint64) {
	t.Helper()
	_, conf, err := activatedOf(f)
	require.NoError(t, err)
	session, err := a.ReplaceSession()
	require.NoError(t, err)
	request := func(round uint64) Request {
		zero := make([]byte, 32)
		tr := &certification.TechnicalRecord{Round: round, Epoch: conf.Epoch, Leader: a.enroll.NodeID, StatHash: zero, FeeHash: zero}
		trHash, err := tr.Hash()
		require.NoError(t, err)
		uc := testcertificates.CreateUnicityCertificate(t, f.NewNodes[0].Signer, &types.InputRecord{Version: 1, RoundNumber: round - 1, Epoch: conf.Epoch, PreviousHash: zero,
			Hash: zero, SummaryValue: []byte{}, Timestamp: 1}, conf, 50+round, zero, trHash)
		uc.UnicitySeal.Epoch, uc.UnicitySeal.Signatures = f.Body.Epoch, nil
		for _, n := range f.NewNodes {
			require.NoError(t, uc.UnicitySeal.Sign(n.PeerConf.ID.String(), n.Signer))
		}
		return Request{UC: uc, Technical: tr, Proposed: &certification.BlockCertificationRequest{PartitionID: conf.PartitionID, ShardID: conf.ShardID, NodeID: a.enroll.NodeID,
			InputRecord: &types.InputRecord{Version: 1, RoundNumber: round, Epoch: conf.Epoch, PreviousHash: zero, Hash: bytes.Repeat([]byte{0xa1}, 32),
				BlockHash: bytes.Repeat([]byte{0xb1}, 32), SummaryValue: []byte{}, Timestamp: uc.UnicitySeal.Timestamp}}}
	}
	_, err = a.Reserve(t.Context(), session, request(high))
	require.ErrorIs(t, err, ErrConflict)
	_, err = a.Reserve(t.Context(), session, request(high+1))
	require.NoError(t, err)
	require.NoError(t, a.Sign(session))
}

// After a long absence the epoch it last operated at admits no older input record than a joiner's bound does.
func TestAReturnAfterALongAbsenceTakesTheJoinersInputRecordBound(t *testing.T) {
	ctx := context.Background()
	removal, dropped, self := governedRemoval(t, 0, nil)
	a := proofAuthority(t, removal, dropped)
	a.irAckSeen = true
	last := removal
	for range handoff.MaxSupersessionSpan {
		_, err := a.AdvanceWithProof(ctx, bundleOf(t, last))
		require.NoError(t, err)
		last = electedAgain(t, last, nil)
	}
	_, err := a.AdvanceWithProof(ctx, bundleOf(t, last))
	require.NoError(t, err)
	res, err := a.AdvanceWithProof(ctx, bundleOf(t, electedAgain(t, last, &self)))
	require.NoError(t, err)
	require.True(t, res.Advanced)
	require.False(t, a.irBaseKnown || a.irAckSeen)
}

// An identity elected with another node and key was given another binding: this authority never signs again, whatever a later election
// names. The same holds when its binding is elected for another identity, for a removal by evidence, and without a governed result.
func TestAReplacedOrExcludedAuthorityDoesNotReturn(t *testing.T) {
	ctx := context.Background()
	closed := func(t *testing.T, a *Authority, steps ...*q3fixture.Fixture) {
		t.Helper()
		for _, f := range steps {
			res, err := a.AdvanceWithProof(ctx, bundleOf(t, f))
			require.NoError(t, err)
			require.True(t, res.Retired && a.retired)
			require.False(t, res.Advanced)
			require.Nil(t, a.returnID)
			_, err = a.ReplaceSession()
			require.ErrorIs(t, err, ErrRetired)
		}
	}
	rebound := func(t *testing.T, id assignment.Identity) *assignment.Identity {
		id.EVMNodeID, id.EVMKey = nodeid.Named("evm-rebound"), newPub(t)
		return &id
	}

	t.Run("replaced at the election that leaves the old binding out", func(t *testing.T) {
		removal, dropped, self := governedRemoval(t, 0, func(c *assignment.Candidate) {
			i := slices.IndexFunc(c.Authorization.K, func(k assignment.Identity) bool {
				return !slices.ContainsFunc(c.Identities, func(id assignment.Identity) bool { return bytes.Equal(k.StakingID, id.StakingID) })
			})
			seatNewcomer(t, c, *rebound(t, c.Authorization.K[i]))
		})
		without := electedAgain(t, removal, nil)
		closed(t, proofAuthority(t, removal, dropped), removal, without, electedAgain(t, without, &self))
	})
	t.Run("replaced at a later election", func(t *testing.T) {
		removal, dropped, self := governedRemoval(t, 0, nil)
		a := proofAuthority(t, removal, dropped)
		_, err := a.AdvanceWithProof(ctx, bundleOf(t, removal))
		require.NoError(t, err)
		require.Equal(t, self.StakingID, a.returnID)
		replaced := electedAgain(t, removal, rebound(t, self))
		without := electedAgain(t, replaced, nil)
		closed(t, a, replaced, without, electedAgain(t, without, &self))
	})
	t.Run("the binding elected for another identity", func(t *testing.T) {
		removal, dropped, self := governedRemoval(t, 0, nil)
		a := proofAuthority(t, removal, dropped)
		_, err := a.AdvanceWithProof(ctx, bundleOf(t, removal))
		require.NoError(t, err)
		other := self
		other.StakingID = binary.BigEndian.AppendUint64(make([]byte, 24), 77)
		moved := electedAgain(t, removal, &other)
		closed(t, a, moved, electedAgain(t, moved, &self))
	})
	t.Run("excluded by evidence", func(t *testing.T) {
		removal, dropped, self := governedRemoval(t, continuity.EvidenceExclusion, nil)
		closed(t, proofAuthority(t, removal, dropped), removal, electedAgain(t, removal, &self))
	})
	t.Run("no governed result", func(t *testing.T) {
		removal := q3fixture.New(t, q3fixture.Options{Assignment: true})
		_, dropped := keptAndDropped(t, removal)
		closed(t, proofAuthority(t, removal, dropped), removal)
	})
}

func newPub(t *testing.T) []byte {
	t.Helper()
	signer, err := abcrypto.NewInMemorySecp256K1Signer()
	require.NoError(t, err)
	pub, err := publicKeyOf(signer)
	require.NoError(t, err)
	return pub
}

// What an excluded authority signs for the return: an authorized RESUME offer, and the delegation under its verified P85 pin. Every other
// statement, and every statement of an authority whose key was replaced, stays refused.
func TestAnExcludedAuthoritySignsOnlyWhatItsValidatorReturnsWith(t *testing.T) {
	f := newStandingFixture(t, true)
	resume := f.entry
	resume.Version, resume.Nonce, resume.Action = 2, 2, vrregistration.StandingResume
	require.NoError(t, f.a.ReloadStandingAuthorizations(f.depl, []StandingAuthorization{f.entry, resume}))
	req := f.req
	req.Offer.Version, req.Offer.Nonce, req.Offer.Action, req.Registration.Nonce = 2, 2, vrregistration.StandingResume, 2
	replace := req
	replace.Offer.Action = vrregistration.StandingReplace

	f.a.retired, f.a.returnID = true, []byte{1}
	require.NoError(t, f.a.StandingReady(f.depl, req.Offer, req.Registration))
	sig, err := f.a.SignStanding(req)
	require.NoError(t, err)
	require.Equal(t, f.pub, recoverStanding(t, vrregistration.StandingDigest(f.depl, req.Offer, req.Registration), sig))
	for _, r := range []StandingRequest{f.req, replace} {
		_, err = f.a.SignStanding(r)
		require.ErrorIs(t, err, ErrRetired)
		require.ErrorIs(t, f.a.StandingReady(f.depl, r.Offer, r.Registration), ErrRetired)
	}
	unauthorized := req
	unauthorized.Offer.Nonce++
	_, err = f.a.SignStanding(unauthorized)
	require.ErrorIs(t, err, ErrRegistrationUnauthorized, "the operator authorizes the exact offer, as before")

	f.a.returnID = nil
	_, err = f.a.SignStanding(req)
	require.ErrorIs(t, err, ErrRetired)

	p := pinned(t)
	word, err := possign.NodeIDWord(p.enroll.NodeID)
	require.NoError(t, err)
	pin := posPin()
	delegation := DelegationPossessionRequest{Network: pin.Network, Chain: pin.ChainID, Election: pin.Election, Request: possign.DelegationRequest{Id: pin.IDs[0], Generation: 1,
		Expiry: 1_000_000_000, Binding: possign.DelegationBinding{EvmKey: mustPub(t, p), EvmNodeID: word}}}
	p.retired, p.returnID = true, []byte{1}
	_, err = p.SignDelegationPossession(delegation)
	require.NoError(t, err)
	_, err = p.SignPosPoP(posRequest())
	require.ErrorIs(t, err, ErrRetired)
	other := delegation
	other.Request.Id += 100
	_, err = p.SignDelegationPossession(other)
	require.ErrorIs(t, err, ErrPosPolicy)
	p.pos = nil
	_, err = p.SignDelegationPossession(delegation)
	require.ErrorIs(t, err, ErrRetired, "without a verified pin a retired authority signs no delegation")
	p = pinned(t)
	p.retired = true
	_, err = p.SignDelegationPossession(delegation)
	require.ErrorIs(t, err, ErrRetired)
}
