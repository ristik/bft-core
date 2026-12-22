package signingauthority

import (
	"bytes"
	"context"
	"crypto"
	"crypto/sha256"
	"testing"

	"github.com/stretchr/testify/require"
	epochtrust "github.com/unicitynetwork/bft-core/core/epoch/trust"
	"github.com/unicitynetwork/bft-core/core/handoff"
	assignment "github.com/unicitynetwork/bft-core/core/handoff/assignment"
	handoffstate "github.com/unicitynetwork/bft-core/core/handoff/state"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	possign "github.com/unicitynetwork/bft-core/core/signingauthority/possession"
	vrregistration "github.com/unicitynetwork/bft-core/core/signingauthority/registration"
	"github.com/unicitynetwork/bft-core/internal/testutils/q3fixture"
	abcrypto "github.com/unicitynetwork/bft-go-base/crypto"
	"github.com/unicitynetwork/bft-go-base/types"
)

func recoveryFixture(t *testing.T, primary *q3fixture.Fixture, acknowledged bool, edit func(*assignment.Candidate)) *q3fixture.Fixture {
	t.Helper()
	_, installed, err := activatedOf(primary)
	require.NoError(t, err)
	state, err := storage.NewShardInfo(installed, crypto.SHA256)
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
	primary := q3fixture.New(t, q3fixture.Options{Assignment: true, UTB: true})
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

// electedAgain is the ordinary handoff after prev that puts evm validator back (an excluded node and its key) into the committee in place of
// one of prev's members.
func electedAgain(t *testing.T, prev *q3fixture.Fixture, back *types.NodeInfo) *q3fixture.Fixture {
	t.Helper()
	_, installed, err := activatedOf(prev)
	require.NoError(t, err)
	state, err := storage.NewShardInfo(installed, crypto.SHA256)
	require.NoError(t, err)
	state.IR.Epoch = installed.Epoch
	return q3fixture.New(t, q3fixture.Options{After: prev, Assignment: true, Installed: installed, ShardState: state, MutateCandidate: func(c *assignment.Candidate) {
		if back == nil {
			return
		}
		var succ types.PartitionDescriptionRecord
		require.NoError(t, types.Cbor.Unmarshal(c.Assignment, &succ))
		out := succ.Validators[0].NodeID
		succ.Validators[0] = &types.NodeInfo{NodeID: back.NodeID, SigKey: back.SigKey, Stake: succ.Validators[0].Stake}
		c.Assignment, err = types.Cbor.Marshal(&succ)
		require.NoError(t, err)
		for i := range c.Bindings {
			if c.Bindings[i].EVMNodeID == out {
				c.Bindings[i].EVMNodeID = back.NodeID
			}
		}
		for i := range c.Identities {
			if c.Identities[i].EVMNodeID == out {
				c.Identities[i].EVMNodeID, c.Identities[i].EVMKey = back.NodeID, back.SigKey
			}
		}
	}})
}

// A validator that an acknowledged election left out keeps its authority: when a later election names it with the same key, the authority
// signs in that configuration again. Until then it stays fenced, and nothing of the signing record is forgotten.
func TestAnExcludedAuthorityReturnsWhenElectedAgain(t *testing.T) {
	ctx := context.Background()
	removal := q3fixture.New(t, q3fixture.Options{Assignment: true})
	_, dropped := keptAndDropped(t, removal)
	node := removal.ShardConf.Validators[dropped]
	without := electedAgain(t, removal, nil)
	back := electedAgain(t, without, node)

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
	_, err = a.ReplaceSession()
	require.NoError(t, err)
}

// After a long absence the epoch it last operated at admits no older input record than a joiner's bound does.
func TestAReturnAfterALongAbsenceTakesTheJoinersInputRecordBound(t *testing.T) {
	ctx := context.Background()
	removal := q3fixture.New(t, q3fixture.Options{Assignment: true})
	_, dropped := keptAndDropped(t, removal)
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
	res, err := a.AdvanceWithProof(ctx, bundleOf(t, electedAgain(t, last, removal.ShardConf.Validators[dropped])))
	require.NoError(t, err)
	require.True(t, res.Advanced)
	require.False(t, a.irBaseKnown || a.irAckSeen)
}

// A node named with another key was replaced: this authority's key never signs again, whatever a later election names.
func TestAReplacedKeyDoesNotReturn(t *testing.T) {
	ctx := context.Background()
	removal := q3fixture.New(t, q3fixture.Options{Assignment: true})
	kept, dropped := keptAndDropped(t, removal)
	node := removal.ShardConf.Validators[dropped]
	replaced := electedAgain(t, removal, &types.NodeInfo{NodeID: node.NodeID, SigKey: newPub(t)})
	a := proofAuthority(t, removal, dropped)
	_, err := a.AdvanceWithProof(ctx, bundleOf(t, removal))
	require.NoError(t, err)
	require.True(t, a.returnable)
	for _, f := range []*q3fixture.Fixture{replaced, electedAgain(t, replaced, node)} {
		res, err := a.AdvanceWithProof(ctx, bundleOf(t, f))
		require.NoError(t, err)
		require.True(t, res.Retired)
		require.False(t, res.Advanced || a.returnable)
	}

	a = proofAuthority(t, removal, kept)
	giveKey(t, a, removal.GenesisEVM[dropped].Signer)
	_, err = a.AdvanceWithProof(ctx, bundleOf(t, removal))
	require.NoError(t, err)
	require.True(t, a.retired)
	require.False(t, a.returnable)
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

	f.a.retired, f.a.returnable = true, true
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

	f.a.returnable = false
	_, err = f.a.SignStanding(req)
	require.ErrorIs(t, err, ErrRetired)

	p := pinned(t)
	word, err := possign.NodeIDWord(p.enroll.NodeID)
	require.NoError(t, err)
	pin := posPin()
	delegation := DelegationPossessionRequest{Network: pin.Network, Chain: pin.ChainID, Election: pin.Election, Request: possign.DelegationRequest{Id: pin.IDs[0], Generation: 1,
		Expiry: 1_000_000_000, Binding: possign.DelegationBinding{EvmKey: mustPub(t, p), EvmNodeID: word}}}
	p.retired, p.returnable = true, true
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
