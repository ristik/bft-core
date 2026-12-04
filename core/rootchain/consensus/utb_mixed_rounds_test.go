package consensus

import (
	"crypto"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	handoffstate "github.com/unicitynetwork/bft-core/core/handoff/state"
	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	drctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/votesig"
	"github.com/unicitynetwork/bft-core/core/trustbase"
	"github.com/unicitynetwork/bft-core/core/trustbase/checkpoint"
	"github.com/unicitynetwork/bft-core/internal/testutils/utbchain"
	"github.com/unicitynetwork/bft-go-base/types"
	"github.com/unicitynetwork/bft-go-base/types/hex"
)

// An endorsement signs the successor entry and names no voting round, so endorsements made in different rounds add up to a quorum of the entry although no
// round had a quorum and the handoff was not committed. One faulty root of four and delayed messages are enough: here the handoff ordered in round 10 is
// abandoned, the same handoff ordered in round 12 is committed, and both successor entries verify against their predecessor. This is why
// checkpoint.Verify asks for the commit proof and never accepts an entry's signatures as one (docs/design/utb-checkpoint.md, "Finality").
func TestEndorsementsOfDifferentRoundsAreNotACommit(t *testing.T) {
	const base = 9 // the last round both branches share
	members := utbchain.Committee(t)
	a, b, c, faulty := members[0], members[1], members[2], members[3]
	genesis, err := utb.BuildUnsigned(nil, utbchain.Facts(members, 1, 1))
	require.NoError(t, err)
	previous, err := genesis.EntryID()
	require.NoError(t, err)

	// the entry of the one handoff (same body, same activation round) when it is ordered in the given round
	entry := func(ordered uint64) []byte {
		record := handoffstate.OrderedHandoffRecord{Network: 5, Epoch: 1, OrderedRound: ordered, ActivationRound: 40, PredecessorBodyID: hash32(1),
			FrozenID: hash32(2), NextBodyID: hash32(3), SuccessorTRHash: hash32(4), Kind: "commit"}
		d, err := checkpoint.New(previous, record, hash32(byte(ordered)), 8, types.ShardID{}, hash32(5),
			&types.InputRecord{Version: 1, RoundNumber: 7, PreviousHash: hash32(6), Hash: hash32(7), BlockHash: hash32(8), SummaryValue: []byte{}, Timestamp: 100})
		require.NoError(t, err)
		stateHash, err := d.Hash()
		require.NoError(t, err)
		facts := utbchain.Facts(members, 2, 40)
		facts.StateHash = stateHash[:]
		e, err := utb.BuildUnsigned(genesis, facts)
		require.NoError(t, err)
		raw, err := e.SigBytes()
		require.NoError(t, err)
		return raw
	}
	first, second := entry(10), entry(12)
	require.NotEqual(t, first, second)

	// the executed state of a block is named by the round that ordered the handoff on its branch; 0 is the state before it
	source := func(committed *drctypes.RoundInfo, _ uint64) ([]byte, error) {
		return map[byte][]byte{10: first, 12: second}[committed.CurrentRootHash[0]], nil
	}
	roots := map[string]*SafetyModule{}
	for _, m := range []utbchain.Member{a, b, c} {
		db, err := storage.NewBoltStorage(filepath.Join(t.TempDir(), "rc.db"), storage.WithNoSync())
		require.NoError(t, err)
		t.Cleanup(func() { _ = db.Close() })
		roots[m.ID], err = NewSafetyModule(5, m.ID, m.Signer, db,
			WithDomainBoundSigning(fixedSigning{cfg: votesig.Config{Scheme: votesig.SchemeLegacy, Network: 5, UTB: true}}, nil), WithUTB(source))
		require.NoError(t, err)
	}
	quorum := NewDummyQuorum(3, 1)
	endorsed := map[string]map[string]hex.Bytes{string(first): {}, string(second): {}}

	// propose delivers a block to the voters and returns the certificate of their votes, if they and the faulty root are a quorum
	propose := func(round uint64, parent *drctypes.QuorumCert, tc *drctypes.TimeoutCert, state byte, faultyVotes bool, voters ...utbchain.Member) *drctypes.QuorumCert {
		t.Helper()
		block := &drctypes.BlockData{Round: round, Epoch: 1, Timestamp: 1000, Qc: parent}
		register, vote, qc := NewVoteRegister(), (*abdrc.VoteMsg)(nil), (*drctypes.QuorumCert)(nil)
		count := func(v *abdrc.VoteMsg) {
			if v.UTB != nil {
				endorsed[string(v.UTB.Unsigned)][v.Author] = v.UTB.Signature
			}
			got, err := register.InsertVote(v, quorum)
			require.NoError(t, err)
			if got != nil {
				qc = got
			}
		}
		for _, m := range voters {
			vote, err = roots[m.ID].MakeVote(block, hash32(state), parent, tc)
			require.NoError(t, err, "round %d", round)
			count(vote)
		}
		if faultyVotes { // the faulty root signs the same statement
			v := &abdrc.VoteMsg{VoteInfo: vote.VoteInfo, LedgerCommitInfo: vote.LedgerCommitInfo, HighQc: parent, Author: faulty.ID, Envelope: votesig.EnvelopeUTB}
			require.NoError(t, v.Sign(faulty.Signer))
			if vote.UTB != nil {
				require.NoError(t, v.SignUTB(faulty.Signer, vote.UTB.Unsigned))
			}
			count(v)
		}
		return qc
	}
	// timeout is the certificate of a round from the given high certificates; the faulty root reports any it holds
	timeout := func(round uint64, last *drctypes.TimeoutCert, high map[string]*drctypes.QuorumCert) *drctypes.TimeoutCert {
		t.Helper()
		register := NewVoteRegister()
		var tc *drctypes.TimeoutCert
		for _, m := range members {
			qc, ok := high[m.ID]
			if !ok {
				continue
			}
			msg := abdrc.NewTimeoutMsg(drctypes.NewTimeout(round, 1, qc), m.ID, last)
			if m.ID == faulty.ID {
				require.NoError(t, msg.Sign(m.Signer))
			} else {
				require.NoError(t, roots[m.ID].SignTimeout(msg, last), "timeout of round %d", round)
			}
			got, _, err := register.InsertTimeoutVote(msg, quorum)
			require.NoError(t, err)
			if got != nil {
				tc = got
			}
		}
		require.NotNil(t, tc, "round %d", round)
		return tc
	}
	type highs = map[string]*drctypes.QuorumCert

	common := &drctypes.RoundInfo{Version: 1, RoundNumber: base, ParentRoundNumber: base - 1, Epoch: 1, Timestamp: 1000, CurrentRootHash: hash32(0)}
	commonHash, err := common.Hash(crypto.SHA256)
	require.NoError(t, err)
	qc9 := &drctypes.QuorumCert{VoteInfo: common, LedgerCommitInfo: &types.UnicitySeal{Version: 1, PreviousHash: commonHash}, Signatures: map[string]hex.Bytes{a.ID: {1}}}

	// Round 10 orders the handoff. Its certificate reaches only c, which proposes round 11 on it; nobody else receives that block. c has endorsed.
	qc10 := propose(10, qc9, nil, 10, false, a, b, c)
	require.NotNil(t, qc10)
	tc10 := timeout(10, nil, highs{a.ID: qc9, b.ID: qc9, faulty.ID: qc9})
	require.Nil(t, propose(11, qc10, tc10, 10, false, c))
	tc11 := timeout(11, tc10, highs{a.ID: qc9, b.ID: qc9, faulty.ID: qc9})

	// Round 12 orders the same handoff again on the common parent. Only the faulty root gets its certificate.
	qc12 := propose(12, qc9, tc11, 12, false, a, b, c)
	require.NotNil(t, qc12)
	tc12 := timeout(12, tc11, highs{a.ID: qc9, b.ID: qc9, c.ID: qc10})
	tc13 := timeout(13, tc12, highs{a.ID: qc10, b.ID: qc10, c.ID: qc10})

	// Round 14 extends the first handoff by an empty suffix block; its certificate reaches only b, which endorses in round 15.
	qc14 := propose(14, qc10, tc13, 10, false, a, b, c)
	require.NotNil(t, qc14)
	tc14 := timeout(14, tc13, highs{a.ID: qc10, c.ID: qc10, faulty.ID: qc12})
	require.Nil(t, propose(15, qc14, tc14, 10, true, b), "two of four are no quorum: the first handoff is not committed")

	// The faulty root's certificate of round 12 wins the timeouts and the second handoff is committed by rounds 16 and 17.
	tc15 := timeout(15, tc14, highs{a.ID: qc12, c.ID: qc12, faulty.ID: qc12})
	qc16 := propose(16, qc12, tc15, 12, true, a, c)
	require.NotNil(t, qc16)
	qc17 := propose(17, qc16, nil, 12, true, a, c)
	require.NotNil(t, qc17)
	require.EqualValues(t, 16, qc17.LedgerCommitInfo.RootChainRoundNumber)
	require.Equal(t, second, []byte(qc17.UTB.Unsigned), "the committed handoff is the second one")

	// Both entries carry a quorum of the outgoing committee.
	for name, unsigned := range map[string][]byte{"abandoned": first, "committed": second} {
		raw, err := utb.Signed(unsigned, endorsed[string(unsigned)])
		require.NoError(t, err)
		e, err := types.DecodeRootTrustBaseV2(raw)
		require.NoError(t, err)
		require.NoError(t, e.VerifySuccessor(genesis), name)
	}
}
