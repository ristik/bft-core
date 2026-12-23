package consensus

import (
	"crypto/sha256"
	"errors"
	"maps"
	"path/filepath"
	"slices"
	"testing"
	"time"

	dcrecdsa "github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
	p2pcrypto "github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/stretchr/testify/require"

	vrword "github.com/unicitynetwork/bft-core/core/encoding/word"
	q3format "github.com/unicitynetwork/bft-core/core/epoch/format"
	"github.com/unicitynetwork/bft-core/core/keyvaluedb/memorydb"
	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	"github.com/unicitynetwork/bft-core/core/rootchain/partitions"
	"github.com/unicitynetwork/bft-core/core/rootchain/signerjournal"
	vrregistration "github.com/unicitynetwork/bft-core/core/signingauthority/registration"
	testobservability "github.com/unicitynetwork/bft-core/internal/testutils/observability"
	abcrypto "github.com/unicitynetwork/bft-go-base/crypto"
)

// journalReceiptSigner signs a readiness receipt through the journal's one-candidate-per-view operation, as IssueReadiness does; nothing else.
type journalReceiptSigner struct {
	j     *signerjournal.Journal
	epoch uint64
}

func (s journalReceiptSigner) SignBytes(data []byte) ([]byte, error) {
	d := sha256.Sum256(data)
	return s.j.IssueView(func() (uint64, error) { return s.epoch, nil }, signerjournal.ViewIssue{Intent: d, View: 1, CandidateDigest: d},
		func(sign func([]byte) ([]byte, error)) ([]byte, error) { return sign(data) })
}
func (journalReceiptSigner) SignHash([]byte) ([]byte, error) { return nil, errors.New("bytes only") }
func (journalReceiptSigner) Verifier() (abcrypto.Verifier, error) {
	return nil, errors.New("no verifier")
}
func (journalReceiptSigner) MarshalPrivateKey() ([]byte, error) { return nil, errors.New("in custody") }

// recovers checks a contract-format proof (r || s || v over the digest itself, v 27 or 28) of key.
func recovers(t *testing.T, digest [32]byte, key, sig []byte) {
	t.Helper()
	require.Len(t, sig, 65)
	pub, _, err := dcrecdsa.RecoverCompact(append([]byte{sig[64]}, sig[:64]...), digest[:])
	require.NoError(t, err)
	require.Equal(t, key, pub.SerializeCompressed())
}

// A first-use key enrolls, is elected and votes, and its consensus key never leaves its custody: the key is generated in the home's
// fence; the enrollment proofs (the standing statement's root proof and the VR registration proof) are typed, journaled fence signatures
// made with the voting gate off; the key is elected into the next epoch with its readiness receipt from the journal; and the
// checkpoint-started root then votes in that epoch through the journal, with no conflicting statement under its identity.
func TestFirstUseCustodyKeyEnrollsIsElectedAndVotes(t *testing.T) {
	c := newRulesClusterOf(t, q3format.Q3ConfigUTBFinal)
	replay := new(votingFollower).replaysJumps(t) // the new member's first catch-up may pass over rounds
	replay.cluster(c)
	fifth := c.fifthMember()
	id := fifth.PeerConf.ID
	log := newSignedLog()
	c.net.setFilter(func(from, _ peer.ID, msg any) bool {
		if from == id {
			log.note(msg)
		}
		return false
	})
	c.run()
	voter := c.roots[0]
	generation, err := GenerationOf(voter.cm.utbStore)
	require.NoError(t, err)

	// first use: the key is generated in the fence of the new home and exists nowhere else
	dir := t.TempDir()
	_, err = signerjournal.InitHome(dir)
	require.NoError(t, err)
	binding := signerjournal.Binding{Network: c.old.NetworkID, Generation: generation, NodeID: id.String()}
	tip := voter.cm.utbStore.Tip().Epoch
	journal, err := signerjournal.CreateFirstUse(dir, binding, signerjournal.FirstUse{Statement: []byte("enrollment of a new validator key"), Epoch: tip})
	require.NoError(t, err)
	t.Cleanup(func() { _ = journal.Close() })
	pub := journal.PublicKey()
	binding.Key = pub
	_, err = FirstUseEpoch(voter.cm.utbStore, pub)
	require.NoError(t, err, "no entry of the pinned history names the new key")

	// enrollment, gate off: the root key proofs the membership process needs, each rebuilt from its typed statement and journaled
	header, err := journal.Header()
	require.NoError(t, err)
	require.False(t, header.GateOpen())
	_, evmKey, err := p2pcrypto.GenerateSecp256k1Key(nil)
	require.NoError(t, err)
	evmPub, err := evmKey.Raw()
	require.NoError(t, err)
	evmID, err := peer.IDFromPublicKey(evmKey)
	require.NoError(t, err)
	reg := vrregistration.Registration{RootNodeID: id.String(), RootKey: pub, EVMNodeID: evmID.String(), EVMKey: evmPub, Payee: [20]byte{0xaa}}
	deployment := vrregistration.StandingDeployment{RootNetwork: uint64(c.old.NetworkID), RootGenesis: vrword.Word(generation), Network: vrword.Word{8},
		ChainID: vrword.U64(3), Registry: [20]byte{0x11}, Custody: [20]byte{0x22}, Election: [20]byte{0x33}}
	offer := vrregistration.StandingOffer{Owner: [20]byte{0x44}, ID: 5, CustodyGeneration: 1, Version: 1, Action: vrregistration.StandingEnroll}
	standing := signerjournal.StandingOf(deployment, offer, reg)
	proof, err := journal.SignEnrollment(standing)
	require.NoError(t, err)
	recovers(t, vrregistration.StandingDigest(deployment, offer, reg), pub, proof)
	registration := signerjournal.RegistrationEnrollment{Network: vrword.Word{8}, ChainID: vrword.U64(3), Registry: [20]byte{0x11}, Sender: [20]byte{0x44},
		Registration: signerjournal.RegistrationOf(reg)}
	regProof, err := journal.SignEnrollment(registration)
	require.NoError(t, err)
	recovers(t, vrregistration.RegistrationDigest(false, vrword.Word{8}, vrword.U64(3), [20]byte{0x11}, [20]byte{0x44}, 0, reg), pub, regProof)
	again, err := journal.SignEnrollment(standing)
	require.NoError(t, err)
	require.Equal(t, proof, again, "a retried enrollment gets the recorded signature")
	n, _ := log.snapshot()
	require.Zero(t, n, "enrollment sends nothing on the consensus network")

	// elected: the next epoch's committee names the key, with its readiness receipt from the journal
	permitCheckpointVoting(t, generation)
	require.NoError(t, journal.SetGate(true, generation))
	require.NoError(t, c.handoff(func() abdrc.HandoffApprovalMsg {
		return c.planWithKey(id.String(), pub, journalReceiptSigner{j: journal, epoch: tip + 1}, nil)
	}))
	c.all(30*time.Second, "incumbents installed the epoch that elected the key", func(r *rulesRoot) bool { return r.cm.InstalledRootEpoch() == tip+1 })

	// the new member starts from the checkpoint of that epoch and votes through its custody
	bundle, ok, err := voter.rt.StagedBundle(tip + 1)
	require.NoError(t, err)
	require.True(t, ok)
	entry, err := voter.cm.utbStore.Entry(tip + 1)
	require.NoError(t, err)
	entryID, err := entry.EntryID()
	require.NoError(t, err)
	member := &rulesRoot{node: fifth, trustDB: memorydb.New(), historyDB: memorydb.New(), journalDB: memorydb.New(), utbDB: memorydb.New()}
	member.db, err = storage.NewBoltStorage(filepath.Join(dir, "root.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = member.db.Close() })
	require.NoError(t, member.db.MarkCheckpointFollower(entryID))
	member.orch, err = partitions.NewOrchestration(5, filepath.Join(dir, "orchestration.db"), testobservability.Default(t).Logger())
	require.NoError(t, err)
	t.Cleanup(func() { _ = member.orch.Close() })
	genesis, err := voter.orch.ShardConfigs(1)
	require.NoError(t, err)
	member.orch.EnableHandoffProfile()
	require.NoError(t, member.orch.InitGenesisShardConfigs(slices.Collect(maps.Values(genesis))...))
	member.custody = &CheckpointCustody{Journal: journal}
	c.open(member)
	require.NoError(t, member.rt.Activate(t.Context(), bundle))
	replay.fresh(c, member)
	c.roots = append(c.roots, member)
	c.runRoot(member)
	t.Cleanup(func() {
		if member.stop != nil {
			member.stop()
		}
	})
	require.Eventually(t, func() bool { return member.cm.CheckpointVoting().Voting }, 30*time.Second, 20*time.Millisecond,
		"the elected first-use key's voting prerequisites are met")
	require.Eventually(t, func() bool { return log.votesIn(tip+1) > 0 }, 60*time.Second, 20*time.Millisecond, "the elected key votes")
	require.True(t, c.commits(tip+1, 3, 30*time.Second))
	m, err := journal.Marks(tip + 1)
	require.NoError(t, err)
	require.NotZero(t, m.Voted, "the votes are the journal's")
	_, conflicts := log.snapshot()
	require.Empty(t, conflicts, "no conflicting statement under the identity")
	recs, err := journal.Enrollments()
	require.NoError(t, err)
	require.Len(t, recs, 2, "the enrollment decisions stay in the journal")
}
