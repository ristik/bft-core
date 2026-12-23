package consensus

import (
	"crypto"
	"testing"

	"github.com/stretchr/testify/require"
	q3format "github.com/unicitynetwork/bft-core/core/epoch/format"
	handoffstate "github.com/unicitynetwork/bft-core/core/handoff/state"
	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/votesig"
	"github.com/unicitynetwork/bft-core/internal/testutils/q3fixture"
	abcrypto "github.com/unicitynetwork/bft-go-base/crypto"
	"github.com/unicitynetwork/bft-go-base/types"
	"github.com/unicitynetwork/bft-go-base/types/hex"
)

var legacyFreezeCodecs = []struct {
	name      string
	finalVote bool
	pin, body func(uint64, [32]byte) q3format.ProtocolConfig
}{
	{"codec 3 pin, codec 4 body", false, q3format.Q3ConfigUTB, q3format.Q3ConfigUTBFinal},
	{"codec 4 pin, codec 3 body", true, q3format.Q3ConfigUTBFinal, q3format.Q3ConfigUTB},
}

func TestLegacyFreezeAdmitsBothCrossCodecBodiesWithAllReceipts(t *testing.T) {
	for _, codecs := range legacyFreezeCodecs {
		t.Run(codecs.name, func(t *testing.T) {
			cluster := newRulesClusterOf(t, codecs.pin)
			x := cluster.roots[0].cm
			plan := cluster.plan(func(b *q3format.BodyV3) { b.Config = codecs.body(b.Network, b.Config.Genesis) })
			require.NoError(t, x.AcceptHandoffIntent(plan), "the live plan uses the receipts of the body its members signed")
			rs, err := q3format.DecodeReceipts(plan.Receipts)
			require.NoError(t, err)
			partial, err := q3format.EncodeReceipts(rs[:len(rs)-1])
			require.NoError(t, err)
			badPlan := plan
			badPlan.Receipts = partial
			require.ErrorIs(t, x.AcceptHandoffIntent(badPlan), q3format.ErrReceiptMissing)

			store := x.blockStore()
			parent, err := store.Block(store.CommittedRound())
			require.NoError(t, err)
			signers := map[string]abcrypto.Signer{}
			for _, r := range cluster.roots {
				signers[r.node.PeerConf.ID.String()] = r.node.Signer
			}
			checkLegacyFreezeBlock(t, x, parent, plan, partial, q3format.ErrReceiptMissing, signers)
			body, err := q3format.DecodeBody(plan.Body)
			require.NoError(t, err)
			_, err = cluster.roots[0].rt.History().WithV3(q3format.Link{Body: body})
			require.ErrorIs(t, err, q3format.ErrConfig, "installation still requires the pinned tuple")
		})
	}
}

func TestLegacyExactKFreezeAdmitsBothCrossCodecBodiesWithoutReceipts(t *testing.T) {
	for _, codecs := range legacyFreezeCodecs {
		t.Run(codecs.name, func(t *testing.T) {
			primary := q3fixture.New(t, q3fixture.Options{Assignment: true, UTB: true, UTBFinal: codecs.finalVote})
			w := newRecoveryWorldAs(t, primary, 0)
			x := w.r.manager
			state := w.committedAt(t, w.block.ShardState.Control, w.block.ShardState.States[w.key].IR.BlockHash)
			plan, err := x.planVRRecoveryAt(state)
			require.NoError(t, err)
			body, err := q3format.DecodeBody(plan.Body)
			require.NoError(t, err)
			require.Equal(t, codecs.pin(body.Network, body.Config.Genesis), body.Config)
			body.Config = codecs.body(body.Network, body.Config.Genesis)
			plan.Body = body.Encode()
			require.Empty(t, plan.Receipts)
			require.NoError(t, x.acceptHandoffIntentAtState(plan, state))
			outsideLegacy := body
			outsideLegacy.Config = q3format.Q3ConfigDerived(body.Network, body.Config.Genesis)
			badPlan := plan
			badPlan.Body = outsideLegacy.Encode()
			require.ErrorIs(t, x.acceptHandoffIntentAtState(badPlan, state), q3format.ErrConfig, "the body gate also runs on the receipt-free route")

			member := body.Members[0]
			receipt, err := q3format.SignReceipt(q3format.ContextFor(body, plan.Attempt, [32]byte(plan.Candidate)), member.NodeID, q3fixture.Signers(primary.OldNodes)[member.NodeID])
			require.NoError(t, err)
			withReceipt, err := q3format.EncodeReceipts([]q3format.Receipt{receipt})
			require.NoError(t, err)
			checkLegacyFreezeBlock(t, x, w.block, plan, withReceipt, storage.ErrFreezeV3Receipts, q3fixture.Signers(primary.NewNodes))
		})
	}
}

// checkLegacyFreezeBlock exercises the executed Prepare and Freeze, including the
// state and retained evidence produced by the same Add path used for block replay.
func checkLegacyFreezeBlock(t *testing.T, x *ConsensusManager, parent *storage.ExecutedBlock, plan abdrc.HandoffApprovalMsg,
	badReceipts []byte, wantRefusal error, signers map[string]abcrypto.Signer) {
	t.Helper()
	store := x.blockStore()
	body, err := q3format.DecodeBody(plan.Body)
	require.NoError(t, err)
	id := body.Identity()
	predecessor, err := x.handoffPredecessor()
	require.NoError(t, err)
	round := parent.GetRound() + 1
	activation, ok := storage.PrepareActivationRound(round)
	require.True(t, ok)
	prepare := handoffstate.OrderedHandoffRecord{Network: body.Network, Epoch: parent.BlockData.Epoch, Attempt: plan.Attempt,
		Kind: "prepare", OrderedRound: round, ActivationRound: max(activation, plan.ActivationRound), PredecessorBodyID: predecessor,
		NextBodyID: id[:], FrozenID: make([]byte, 32), SuccessorTRHash: make([]byte, 32)}
	child := func(parent *storage.ExecutedBlock, records ...[]byte) *rctypes.BlockData {
		round := parent.GetRound() + 1
		author, err := x.leaderSelector.GetLeaderForRound(round)
		require.NoError(t, err)
		return &rctypes.BlockData{Version: rctypes.VersionHandoff, Round: round, Epoch: parent.BlockData.Epoch, Author: author.String(),
			Timestamp: parent.BlockData.Timestamp + 1, Payload: &rctypes.Payload{Version: rctypes.VersionHandoff, HandoffRecords: records},
			Qc: legacyFreezeParentQC(t, x, parent, signers)}
	}
	_, err = store.Add(child(parent, prepare.Bytes()), nil)
	require.NoError(t, err)
	prepared, err := store.Block(round)
	require.NoError(t, err)
	frozenParent := prepared.ShardState.Control.FrozenParent
	require.Len(t, frozenParent, 32)
	freeze := prepare
	freeze.Kind, freeze.OrderedRound = "freeze", round+1
	freeze.FrozenID = handoffstate.D4FrozenID(id[:], body.StateSummary, frozenParent, plan.Candidate, plan.Attempt, predecessor)
	message, err := storage.EndorsementBytes(freeze)
	require.NoError(t, err)
	endorsements := make(map[string]hex.Bytes, len(signers))
	for node, signer := range signers {
		endorsements[node], err = signer.SignBytes(message)
		require.NoError(t, err)
	}
	companion := func(receipts []byte) []byte {
		raw, err := (storage.FreezeV3Authorization{Version: 3, Body: plan.Body, Parent: frozenParent, Candidate: plan.Candidate,
			Preimage: plan.CandidatePreimage, Receipts: receipts, Signatures: endorsements}).Bytes()
		require.NoError(t, err)
		return raw
	}
	require.ErrorIs(t, store.TrialExecute(child(prepared, freeze.Bytes(), companion(badReceipts)), nil), wantRefusal)
	_, err = store.Add(child(prepared, freeze.Bytes(), companion(plan.Receipts)), nil)
	require.NoError(t, err)
	endorsed, err := store.Block(freeze.OrderedRound)
	require.NoError(t, err)
	require.Equal(t, "endorsed", endorsed.ShardState.Control.Phase)
	retained, err := store.HandoffBody(id[:])
	require.NoError(t, err)
	require.Equal(t, plan.Body, retained)
}

func legacyFreezeParentQC(t *testing.T, x *ConsensusManager, parent *storage.ExecutedBlock, signers map[string]abcrypto.Signer) *rctypes.QuorumCert {
	t.Helper()
	info := &rctypes.RoundInfo{Version: 1, RoundNumber: parent.GetRound(), ParentRoundNumber: parent.GetParentRound(),
		Epoch: parent.BlockData.Epoch, Timestamp: parent.BlockData.Timestamp, CurrentRootHash: parent.RootHash}
	cfg, err := x.trustBaseStore.SigningConfig(info.Epoch)
	require.NoError(t, err)
	seal := &types.UnicitySeal{Version: 1}
	var statement []byte
	if cfg.Scheme == votesig.SchemeDomainBound {
		vh, err := cfg.VoteInfoHash(votesig.VoteInfo{Epoch: info.Epoch, Round: info.RoundNumber,
			Parent: info.ParentRoundNumber, Exec: [32]byte(info.CurrentRootHash), Timestamp: info.Timestamp})
		require.NoError(t, err)
		seal.PreviousHash = vh[:]
		statement, _, _, err = rctypes.DomainBoundStatement(cfg, info, seal, false)
		require.NoError(t, err)
	} else {
		seal.NetworkID = x.trustBase.Load().NetworkID
		seal.PreviousHash, err = info.Hash(crypto.SHA256)
		require.NoError(t, err)
		statement, err = seal.SigBytes()
		require.NoError(t, err)
	}
	qc := &rctypes.QuorumCert{VoteInfo: info, LedgerCommitInfo: seal, Scheme: cfg.Scheme, Envelope: cfg.Envelope(), Signatures: make(map[string]hex.Bytes, len(signers))}
	for node, signer := range signers {
		qc.Signatures[node], err = signer.SignBytes(statement)
		require.NoError(t, err)
	}
	require.NoError(t, qc.VerifyWith(x.trustBaseStore))
	return qc
}
