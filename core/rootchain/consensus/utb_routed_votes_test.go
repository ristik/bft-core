package consensus

import (
	"bytes"
	"context"
	"crypto"
	"crypto/sha256"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/stretchr/testify/require"
	abcrypto "github.com/unicitynetwork/bft-go-base/crypto"
	"github.com/unicitynetwork/bft-go-base/types"
	"github.com/unicitynetwork/bft-go-base/types/hex"

	"github.com/unicitynetwork/bft-core/core/epoch/format"
	"github.com/unicitynetwork/bft-core/core/epoch/rules/fence"
	"github.com/unicitynetwork/bft-core/core/epoch/runtime"
	epochtrust "github.com/unicitynetwork/bft-core/core/epoch/trust"
	"github.com/unicitynetwork/bft-core/core/handoff"
	handoffstate "github.com/unicitynetwork/bft-core/core/handoff/state"
	"github.com/unicitynetwork/bft-core/core/keyvaluedb/memorydb"
	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	tbstore "github.com/unicitynetwork/bft-core/core/rootchain/consensus/trustbase"
	drctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/votesig"
	"github.com/unicitynetwork/bft-core/core/rootchain/partitions"
	"github.com/unicitynetwork/bft-core/core/trustbase"
	"github.com/unicitynetwork/bft-core/core/trustbase/activation"
	"github.com/unicitynetwork/bft-core/core/trustbase/history"
	"github.com/unicitynetwork/bft-core/core/trustbase/store"
	"github.com/unicitynetwork/bft-core/internal/testutils/identityfix"
	testobservability "github.com/unicitynetwork/bft-core/internal/testutils/observability"
	"github.com/unicitynetwork/bft-core/internal/testutils/utbchain"
)

// The world of the UTB endorsement property (#1493): four real ConsensusManagers of one UTB epoch, with their real stores, executor, safety module,
// leader selector and vote routing, and one network and clock the test controls.
//
//   - The managers are driven by the handlers their loop calls, one message or one clock event at a time, so a schedule is exact and repeatable. No
//     round clock ever fires by itself: the test says when a round has timed out, and every round is old enough for its leader to go on.
//   - A message is encoded at the send and decoded at the delivery. One to the sender itself is delivered at once, as network.Send does it. Every
//     other message waits in flight until the schedule delivers it, so the schedule can delay, drop and reorder, and it cannot change or read one.
//   - The faulty root runs the same manager. It keeps what it receives, and the schedule chooses which of its messages leave. Its raw signature on an
//     entry is made with its own key alone.
//   - Every endorsement is recorded where the key makes it, before the vote is durable: a share exists from then on, also when it never leaves the root.
type utbWorld4 struct {
	t       *testing.T
	ctx     context.Context
	o       utbWorldOptions
	members []utbchain.Member
	trust   *types.RootTrustBaseV1
	pinned  *types.RootTrustBaseV1 // the genesis of the V3 history: the same committee, with the equal weights a genesis has
	genesis *types.RootTrustBaseV2
	body    q3format.BodyV3
	roots   []*utbRoot4
	faulty  int
	base    uint64 // the round of the committed endorsed head all roots start from
	now     uint64
	wire    []*utbEnvelope
	// what honest roots have signed, and the same shares as far as the faulty root has received them
	issued, held map[string]map[int]hex.Bytes
	heard        []*abdrc.TimeoutMsg // the timeout votes the faulty root received
	committed    map[string]uint64   // the entries of committed handoffs -> the round that ordered it
	log          []string
	proposals    map[uint64]*utbEnvelope // the last proposal sent for each round, to deliver one again
	onSend       func(msg any) any       // set by a test that has a faulty leader change what it sends
	signings     []utbSigning            // every raw signature of an honest root on an entry, in order
	seed         *storage.ShardStates    // the shards of the genesis, which every head starts from
}

// utbSigning is one use of an honest root's key on an unsigned entry, in the round the root was in.
type utbSigning struct {
	root  int
	round uint64
}

type utbRoot4 struct {
	w      *utbWorld4
	i      int
	id     peer.ID
	dir    string
	trust  *tbstore.TrustBaseStore
	db     storage.BoltDB
	orch   *partitions.Orchestration
	entry  *utbstore.Store
	q3DB   *memorydb.MemoryDB // the install journal of its verified V3 history
	cm     *ConsensusManager
	inbox  []any // its own messages, not yet handled
	stop   context.CancelFunc
	opened bool
	down   bool // crashed: it handles nothing until restart
	// crashOnVote stops the root right before its next vote that carries an endorsement would leave it: the vote is durable and never sent
	crashOnVote bool
	unsent      []byte // the encoding of that vote
	// failWrite makes the next write of a vote that carries an endorsement fail, once: the share exists and the root has no record of it
	failWrite, failed bool
	mute              bool // nothing it sends reaches another root
}

type utbEnvelope struct {
	from, to int
	kind     string // proposal, vote, timeout, other
	round    uint64
	typ      reflect.Type
	raw      []byte
	done     bool
}

type utbWorldOptions struct {
	faulty int
	base   uint64 // the committed head
	freeze uint64 // the round of its Freeze
	// activation is what the Prepare asked for; a Commit ordered later than 8 rounds before it moves it
	activation uint64
	author     int // of the head
	now        uint64
	stake      string                    // distinguishes the body of another attempt
	weights    []uint64                  // of the old committee, in node-id order; nil: one each. Only under scheme 2, the scheme of the epochs that have weights
	disjoint   bool                      // the successor has no member of the old committee
	selector   func(w *utbWorld4) Leader // nil: the manager's own (legacy policy, the one of a genesis epoch)
	signing    votesig.Config            // scheme 0: the UTB profile of a genesis epoch (scheme 1)
	final      bool                      // a root endorses the entry once the handoff is final (#1493), and not with the vote that commits it
}

// utbSigner is the root's key. It reports every entry it signs, whatever the code around it does with the signature.
type utbSigner struct {
	abcrypto.Signer
	signed func(entry []byte, sig hex.Bytes)
}

func (s utbSigner) SignBytes(data []byte) ([]byte, error) {
	sig, err := s.Signer.SignBytes(data)
	if err != nil {
		return nil, err
	}
	if _, err := utb.DecodeUnsigned(data); err == nil {
		s.signed(data, sig)
	}
	return sig, nil
}

// utbDecisions sees every signed vote when it is made durable, and can fail to make it so.
type utbDecisions struct {
	storage.BoltDB
	write func(*abdrc.VoteMsg) error
}

var errUTBWrite = errors.New("disk full")

func (s utbDecisions) RecordSignedDecision(kind storage.DecisionKind, epoch, round uint64, statement, message []byte) ([]byte, error) {
	if kind == storage.DecisionVote {
		var v abdrc.VoteMsg
		if err := types.Cbor.Unmarshal(message, &v); err != nil {
			return nil, err
		}
		if err := s.write(&v); err != nil {
			return nil, err
		}
	}
	return s.BoltDB.RecordSignedDecision(kind, epoch, round, statement, message)
}

func (s utbDecisions) RecordSignedDecisionWithRounds(kind storage.DecisionKind, epoch, round uint64, statement, message []byte, qcRound, votedRound uint64) ([]byte, error) {
	if kind == storage.DecisionVote {
		var v abdrc.VoteMsg
		if err := types.Cbor.Unmarshal(message, &v); err != nil {
			return nil, err
		}
		if err := s.write(&v); err != nil {
			return nil, err
		}
	}
	return s.BoltDB.RecordSignedDecisionWithRounds(kind, epoch, round, statement, message, qcRound, votedRound)
}

func newUTBWorld4(t *testing.T, o utbWorldOptions) *utbWorld4 {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	w := &utbWorld4{t: t, ctx: ctx, o: o, members: utbchain.Committee(t), faulty: o.faulty, base: o.base, now: o.now, issued: map[string]map[int]hex.Bytes{},
		held: map[string]map[int]hex.Bytes{}, committed: map[string]uint64{}, proposals: map[uint64]*utbEnvelope{}}
	slices.SortFunc(w.members, func(a, b utbchain.Member) int { return strings.Compare(a.ID, b.ID) })
	infos := make([]*types.NodeInfo, len(w.members))
	for i, m := range w.members {
		infos[i] = &types.NodeInfo{NodeID: m.ID, SigKey: m.Key, Stake: 1}
		if o.weights != nil {
			infos[i].Stake = o.weights[i]
		}
	}
	var err error
	w.trust, err = types.NewTrustBase(5, infos)
	require.NoError(t, err)
	for _, m := range w.members {
		require.NoError(t, w.trust.Sign(m.ID, m.Signer))
	}
	w.pinned = w.trust
	if o.weights != nil {
		equal := make([]*types.NodeInfo, len(infos))
		for i, n := range infos {
			equal[i] = &types.NodeInfo{NodeID: n.NodeID, SigKey: n.SigKey, Stake: 1}
		}
		w.pinned, err = types.NewTrustBase(5, equal)
		require.NoError(t, err)
		for _, m := range w.members {
			require.NoError(t, w.pinned.Sign(m.ID, m.Signer))
		}
	}
	w.genesis, err = utb.BuildUnsigned(nil, utb.FromProjection(w.trust))
	require.NoError(t, err)
	predecessor, err := w.trust.Hash(crypto.SHA256)
	require.NoError(t, err)
	if w.o.signing.Scheme == votesig.SchemeDomainBound {
		w.o.signing.Genesis, w.o.signing.UTBFinal = [32]byte(predecessor), o.final
	}
	for i, m := range w.members {
		id, err := peer.Decode(m.ID)
		require.NoError(t, err)
		r := &utbRoot4{w: w, i: i, id: id, dir: t.TempDir()}
		w.roots = append(w.roots, r)
		r.open(w.o)
	}
	w.begin()
	return w
}

// attempt is the successor body the handoff of the world is for.
func (w *utbWorld4) attempt(predecessor []byte) q3format.BodyV3 {
	t, o := w.t, w.o
	weights := make(epochtrust.WeightSet, len(w.members))
	for i, next := range w.members {
		if o.disjoint {
			next = utbchain.Committee(t, 4+i)[0]
		}
		weights[i] = epochtrust.Member{StakingID: fmt.Sprintf("stake%s-%d", o.stake, i), NodeID: next.ID, ConsensusKey: next.Key, Weight: 1}
	}
	pinned, err := w.pinned.Hash(crypto.SHA256)
	require.NoError(t, err)
	link, err := q3format.Prior{Network: 5, Epoch: 1, BodyVersion: 1, Identity: pinned}.Hash()
	require.NoError(t, err)
	tuple := q3format.Q3ConfigUTB
	if o.final {
		tuple = q3format.Q3ConfigUTBFinal
	}
	body := q3format.BodyV3{Network: 5, Epoch: 2, EarliestActivation: o.activation, Members: weights, RootThreshold: 3, PredecessorHash: link,
		StateSummary: bytes.Repeat([]byte{0x22}, 32), Config: tuple(5, [32]byte(pinned))}
	candidate, err := handoffstate.D4OperatorCandidateDigest(body.Members)
	require.NoError(t, err)
	body.ChangeRecordHash = handoffstate.D4CandidateContextHash(5, predecessor, 0, candidate[:], o.activation)
	require.NoError(t, body.Validate())
	return body
}

// again is another attempt of the same handoff after the last one was aborted: every root starts from its disk, with all that it has signed and stored, and
// the committed head is the new attempt's.
func (w *utbWorld4) again(change func(*utbWorldOptions)) {
	change(&w.o)
	w.base, w.wire, w.heard = w.o.base, nil, nil
	for _, r := range w.roots {
		r.down, r.inbox = true, nil
		r.stop()
		r.down = false
		r.open(w.o)
	}
	w.begin()
}

// begin starts all roots from the committed head of the world's options.
func (w *utbWorld4) begin() {
	t, o := w.t, w.o
	predecessor, err := w.trust.Hash(crypto.SHA256)
	require.NoError(t, err)
	w.body = w.attempt(predecessor)
	head := w.head(o, predecessor)
	for _, r := range w.roots {
		id := w.body.Identity()
		require.NoError(t, r.db.StoreHandoffBody(id[:], w.body.Encode())) // what executing the Freeze retains
		s, err := storage.NewFromCheckpoint(crypto.SHA256, head, r.cm.safety.storage.(PersistentStore), r.orch, r.cm.log, storage.GenesisPins{}, storage.ProfileHandoff)
		require.NoError(t, err)
		require.NoError(t, configureHandoffAuthorities(s, w.trust, nil, r.cm.q3, nil))
		r.useStore(s)
		if o.signing.Scheme == votesig.SchemeDomainBound { // the empty block the head's commit certificate is of
			_, err := s.Add(&drctypes.BlockData{Version: 3, Author: w.members[o.author].ID, Round: o.base + 1, Epoch: 1, Timestamp: w.now, Qc: head.Qc,
				Payload: &drctypes.Payload{Version: 3}}, nil)
			require.NoError(t, err)
			_, err = s.ProcessQc(head.CommitQc)
			require.NoError(t, err)
		}
		r.start()
	}
	// The leader of the first round has the certificate of the head, as if it had just formed it. A start alone makes nobody propose.
	first, err := w.roots[0].cm.leaderSelector.GetLeaderForRound(w.roots[0].round())
	require.NoError(t, err)
	r := w.roots[w.index(first)]
	r.cm.processNewRoundEvent(w.ctx)
	r.settle()
}

// utbAuthority is the verified V3 history of a root, as production binds it. A world of the domain-bound scheme signs its genesis epoch like an
// activated one, which no history does: so the committee and its genesis are the same in both schemes.
type utbAuthority struct {
	*q3active.Runtime
	genesis votesig.Config
}

func (a utbAuthority) Signing(epoch uint64) (votesig.Config, error) {
	if a.genesis.Scheme == votesig.SchemeDomainBound && epoch == 1 {
		return a.genesis, nil
	}
	return a.Runtime.Signing(epoch)
}

var utbEmptyDatabases = sync.OnceValue(func() map[string][]byte {
	dir, err := os.MkdirTemp("", "utb-empty")
	if err != nil {
		panic(err)
	}
	defer os.RemoveAll(dir)
	db, err := storage.NewBoltStorage(filepath.Join(dir, "root.db"), storage.WithNoSync())
	if err != nil {
		panic(err)
	}
	orch, err := partitions.NewOrchestration(5, filepath.Join(dir, "orchestration.db"), slog.New(slog.DiscardHandler), partitions.WithNoSync())
	if err != nil {
		panic(err)
	}
	if err := errors.Join(db.Close(), orch.Close()); err != nil {
		panic(err)
	}
	out := map[string][]byte{}
	for _, name := range []string{"root.db", "orchestration.db"} {
		if out[name], err = os.ReadFile(filepath.Join(dir, name)); err != nil {
			panic(err)
		}
	}
	return out
})

// open builds the manager from what is on disk.
func (r *utbRoot4) open(o utbWorldOptions) {
	t, w := r.w.t, r.w
	obs := testobservability.NOPObservability()
	var err error
	if !r.opened {
		for name, raw := range utbEmptyDatabases() { // creating a database syncs the disk, opening one does not
			require.NoError(t, os.WriteFile(filepath.Join(r.dir, name), raw, 0600))
		}
	}
	r.db, err = storage.NewBoltStorage(filepath.Join(r.dir, "root.db"), storage.WithNoSync())
	require.NoError(t, err)
	r.orch, err = partitions.NewOrchestration(5, filepath.Join(r.dir, "orchestration.db"), obs.Logger(), partitions.WithNoSync())
	require.NoError(t, err)
	if !r.opened {
		id, err := w.genesis.EntryID()
		require.NoError(t, err)
		r.entry, err = utbstore.Open(memorydb.New(), w.genesis, id)
		require.NoError(t, err)
	}
	r.trust, err = tbstore.NewTrustBaseStore(memorydb.New(), obs.Logger())
	require.NoError(t, err)
	require.NoError(t, r.trust.Store(w.trust))
	if r.q3DB == nil {
		r.q3DB = memorydb.New()
	}
	tuple := q3format.Q3ConfigUTB
	if o.final {
		tuple = q3format.Q3ConfigUTBFinal
	}
	protocol, err := q3format.ConfigOf(w.pinned, tuple)
	require.NoError(t, err)
	rt, err := q3active.New(q3active.Config{DB: r.q3DB, Genesis: w.pinned, Protocol: protocol})
	require.NoError(t, err)
	authority := utbAuthority{Runtime: rt, genesis: o.signing}
	require.NoError(t, r.trust.BindSigningAuthority(authority))
	history, err := trusthistorystore.Open(context.Background(), memorydb.New(), w.trust, sha256.Sum256([]byte("utb-routed")), trustactivation.Verifier{})
	require.NoError(t, err)
	params := *NewConsensusParams()
	params.BlockRate, params.LocalTimeout = time.Hour, 10*time.Hour // the test is the clock
	params.NetworkProfileVersion = storage.ProfileHandoff
	db := utbDecisions{BoltDB: r.db, write: r.write}
	r.cm, err = NewConsensusManager(r.id, r.trust, r.orch, r, utbSigner{w.members[r.i].Signer, r.signed}, db, obs, storage.GenesisPins{}, WithConsensusParams(params),
		WithRecoveryProfile2(history), WithUTBStore(r.entry), WithQ3(authority))
	require.NoError(t, err)
	if !r.opened {
		conf := &types.PartitionDescriptionRecord{Version: 1, NetworkID: 5, PartitionID: 8, PartitionTypeID: 8,
			TypeIDLen: 8, UnitIDLen: 256, EpochStart: 1, T2Timeout: 5 * time.Second, Validators: w.pinned.RootNodes}
		require.NoError(t, r.orch.InitGenesisShardConfigs(conf))
		require.NoError(t, r.orch.SetGenesisIdentities(conf.PartitionID, conf.ShardID, identityfix.Seats(conf)))
	}
	r.opened = true
	r.cm.safety.now = func() uint64 { return w.now } // the proposer takes max(wall clock, parent), so every timestamp is the head's
	if o.selector != nil {
		r.cm.leaderSelector = o.selector(w)
	}
	ctx, cancel := context.WithCancel(w.ctx)
	cm := r.cm
	go func() { // the certificates of a commit, which nobody consumes here
		for {
			select {
			case <-ctx.Done():
				return
			case <-cm.ucSink:
			}
		}
	}()
	db0, orch := r.db, r.orch
	r.stop = func() { cancel(); cm.pacemaker.Stop(); _ = db0.Close(); _ = orch.Close() }
	t.Cleanup(func() {
		if !r.down {
			r.down = true
			r.stop()
		}
	})
}

// useStore installs a block store with the collaborators NewConsensusManager gives its own.
func (r *utbRoot4) useStore(s *storage.BlockStore) {
	s.SetLeaderInputs(r.cm.blockStore().LeaderInputs())
	s.SetUTBBinding(utbBindingFor(r.trust.SigningConfig, s, r.entry.Entry, nil))
	s.SetUTBRetention(utbRetentionFor(r.trust.SigningConfig, r.trust, s, r.entry, r.cm.log))
	r.cm.storeRef.Store(s)
	var err error
	r.cm.irReqVerifier, err = NewIRChangeReqVerifier(r.cm.params, s)
	require.NoError(r.w.t, err)
	r.cm.t2Timeouts, err = NewT2TimeoutGenerator(r.cm.params)
	require.NoError(r.w.t, err)
}

func (r *utbRoot4) start() {
	require.NoError(r.w.t, r.cm.startContext(r.w.ctx))
	r.settle()
}

// head is the committed state all roots start from: an endorsed handoff, signed by the whole committee.
func (w *utbWorld4) head(o utbWorldOptions, predecessor []byte) *abdrc.CommittedBlock {
	t := w.t
	if w.seed == nil {
		seedStore := w.roots[0].cm.blockStore()
		_, err := seedStore.Add(&drctypes.BlockData{Version: 3, Round: 2, Epoch: 1, Timestamp: w.now, Qc: seedStore.GetHighQc(), Payload: &drctypes.Payload{Version: 3}}, nil)
		require.NoError(t, err)
		seed, err := seedStore.Block(2)
		require.NoError(t, err)
		w.seed = &seed.ShardState
	}
	state := *w.seed
	key := types.PartitionShardID{PartitionID: 8, ShardID: types.ShardID{}.Key()}
	shard := *state.States[key]
	ir := *shard.IR
	ir.BlockHash, ir.Hash = bytes.Repeat([]byte{5}, 32), bytes.Repeat([]byte{0x37}, 32)
	shard.IR, shard.RootHash = &ir, bytes.Clone(ir.Hash)
	shard.Reference = drctypes.ShardReference{Round: o.base - 1, Time: w.now, Epoch: 1}
	state.States = map[types.PartitionShardID]*storage.ShardInfo{key: &shard}
	bodyID := w.body.Identity()
	freeze := handoffstate.OrderedHandoffRecord{Network: 5, Epoch: 1, Kind: "freeze", OrderedRound: o.freeze, ActivationRound: o.activation,
		PredecessorBodyID: predecessor, FrozenID: bytes.Repeat([]byte{2}, 32), NextBodyID: bodyID[:], SuccessorTRHash: make([]byte, 32)}
	state.Control = &handoffstate.ControlState{Network: 5, Epoch: 1, Phase: "endorsed", OrderedRound: o.freeze, PredecessorBodyID: predecessor,
		RecordBytes: freeze.Bytes(), PreviousDigest: bytes.Repeat([]byte{1}, 32), FrozenParent: bytes.Clone(ir.BlockHash),
		CommitDeadlineRounds: vrrules.FreezeCommitExpiryRounds, CommitExpiryRound: o.freeze + vrrules.FreezeCommitExpiryRounds + 1}
	tree, _, err := state.UnicityTree(crypto.SHA256)
	require.NoError(t, err)
	certify := func(round uint64, root []byte, commits bool) *drctypes.QuorumCert {
		commit := round
		if commits && o.signing.Scheme == votesig.SchemeDomainBound {
			round++ // a committing certificate is of the round after the one it commits; scheme 2 checks it
		}
		register := NewVoteRegister()
		var qc *drctypes.QuorumCert
		for _, m := range w.members {
			if qc != nil {
				break
			}
			info := &drctypes.RoundInfo{Version: 1, RoundNumber: round, ParentRoundNumber: round - 1, Epoch: 1, Timestamp: w.now, CurrentRootHash: root}
			v := &abdrc.VoteMsg{VoteInfo: info, Author: m.ID, Envelope: w.envelope()}
			seal := func(hash []byte) {
				v.LedgerCommitInfo = &types.UnicitySeal{Version: 1, PreviousHash: hash}
				if commits {
					v.LedgerCommitInfo = &types.UnicitySeal{Version: 1, NetworkID: 5, PreviousHash: hash, RootChainRoundNumber: commit, Epoch: 1, Timestamp: w.now, Hash: root}
				}
			}
			if o.signing.Scheme == votesig.SchemeDomainBound {
				vi := votesig.VoteInfo{Epoch: 1, Round: round, Parent: round - 1, Timestamp: w.now}
				copy(vi.Exec[:], root)
				h, err := o.signing.VoteInfoHash(vi)
				require.NoError(t, err)
				seal(h[:])
				require.NoError(t, v.SignDomainBound(m.Signer, o.signing))
			} else {
				h, err := info.Hash(crypto.SHA256)
				require.NoError(t, err)
				seal(h)
				require.NoError(t, v.Sign(m.Signer))
			}
			v.Envelope = w.envelope()
			got, err := register.InsertVote(v, profile2QuorumInfo{w.trust})
			require.NoError(t, err)
			if got != nil {
				qc = got
			}
		}
		require.NotNil(t, qc)
		return qc
	}
	block := &drctypes.BlockData{Version: 3, Author: w.members[o.author].ID, Round: o.base, Epoch: 1, Timestamp: w.now,
		Qc: certify(o.base-1, bytes.Repeat([]byte{9}, 32), false), Payload: &drctypes.Payload{Version: 3}}
	return &abdrc.CommittedBlock{Block: block, Qc: certify(o.base, tree.RootHash(), false), CommitQc: certify(o.base, tree.RootHash(), true), Control: state.Control,
		ShardInfo: []abdrc.ShardInfo{{Partition: 8, T2Timeout: shard.T2Timeout, RootHash: shard.RootHash, PrevEpochStat: shard.PrevEpochStat, Stat: shard.Stat,
			PrevEpochFees: shard.PrevEpochFees, Fees: shard.Fees, IR: shard.IR, IRTR: shard.TR, ShardConfHash: shard.ShardConfHash, Reference: &shard.Reference, AssignmentStart: shard.AssignmentStart}}}
}

func (w *utbWorld4) envelope() uint64 {
	if w.o.final {
		return votesig.EnvelopeUTBFinal
	}
	return votesig.EnvelopeUTB
}

// signed records an endorsement at the moment the key has made it. A root votes in the round it is in.
func (r *utbRoot4) signed(entry []byte, sig hex.Bytes) {
	round := r.round()
	r.w.notef("round %d: root %d signs entry %s", round, r.i, r.w.name(entry))
	if r.i != r.w.faulty {
		if r.w.o.final {
			r.requireFinalAncestor(round, entry)
		}
		r.w.signings = append(r.w.signings, utbSigning{r.i, round})
		addShare(r.w.issued, entry, r.i, sig)
	}
}

// write is called before a signed vote is made durable.
func (r *utbRoot4) write(v *abdrc.VoteMsg) error {
	if v.UTB == nil {
		return nil
	}
	if r.i != r.w.faulty {
		require.Contains(r.w.t, r.w.issued[string(v.UTB.Unsigned)], r.i, "the key's use was seen before the write")
		require.Equal(r.w.t, r.round(), v.VoteInfo.RoundNumber, "and in the round of the vote")
	}
	if r.failWrite {
		r.failWrite, r.failed = false, true
		r.w.notef("round %d: root %d cannot write its vote", v.VoteInfo.RoundNumber, r.i)
		return errUTBWrite
	}
	return nil
}

func addShare(to map[string]map[int]hex.Bytes, entry []byte, signer int, sig hex.Bytes) {
	if to[string(entry)] == nil {
		to[string(entry)] = map[int]hex.Bytes{}
	}
	to[string(entry)][signer] = bytes.Clone(sig)
}

func (w *utbWorld4) notef(format string, args ...any) {
	w.log = append(w.log, fmt.Sprintf(format, args...))
}

func (w *utbWorld4) name(unsigned []byte) string {
	e, err := utb.DecodeUnsigned(unsigned)
	require.NoError(w.t, err)
	return fmt.Sprintf("{epoch %d from round %d}", e.Epoch, e.EpochStart)
}

// restart starts a crashed root again from its disk, by the constructor a process start uses.
func (w *utbWorld4) restart(i int) {
	r := w.roots[i]
	require.True(w.t, r.down)
	r.stop()
	r.down = false
	r.open(w.o)
	w.notef("root %d restarts", i)
	r.start()
}

func (w *utbWorld4) index(id peer.ID) int {
	return slices.IndexFunc(w.roots, func(r *utbRoot4) bool { return r.id == id })
}

// --- the network and the clock ---

// ReceivedChannel is not read: the world hands every message to the handler itself.
func (r *utbRoot4) ReceivedChannel() <-chan any { return nil }

func (r *utbRoot4) Send(_ context.Context, msg any, receivers ...peer.ID) error {
	w := r.w
	if r.down {
		return nil
	}
	if w.onSend != nil {
		msg = w.onSend(msg)
	}
	raw, err := types.Cbor.Marshal(msg)
	if err != nil {
		return err
	}
	w.requireRecorded(msg)
	to := make([]int, 0, len(receivers))
	for _, id := range receivers {
		to = append(to, w.index(id))
	}
	slices.Sort(to) // the managers collect receivers in maps
	for _, i := range slices.Compact(to) {
		e := &utbEnvelope{from: r.i, to: i, kind: "other", typ: reflect.TypeOf(msg).Elem(), raw: raw}
		switch m := msg.(type) {
		case *abdrc.ProposalMsg:
			e.kind, e.round = "proposal", m.Block.Round
			w.proposals[e.round] = e
		case *abdrc.VoteMsg:
			e.kind, e.round = "vote", m.VoteInfo.RoundNumber
			if r.crashOnVote && m.UTB != nil {
				r.crashOnVote, r.down, r.inbox, r.unsent = false, true, nil, raw
				w.notef("round %d: root %d crashes before its vote leaves", e.round, r.i)
				return nil
			}
		case *abdrc.TimeoutMsg:
			e.kind, e.round = "timeout", m.Timeout.Round
		}
		if i == r.i {
			r.inbox = append(r.inbox, e.decode(w.t)) // network.Send hands a message to the sender itself directly
			if r.i == w.faulty && e.kind == "vote" {
				w.keep(e)
			}
			continue
		}
		if !r.mute {
			w.wire = append(w.wire, e)
		}
	}
	return nil
}

func (e *utbEnvelope) decode(t *testing.T) any {
	m := reflect.New(e.typ).Interface()
	require.NoError(t, types.Cbor.Unmarshal(e.raw, m))
	return m
}

// keep is the faulty root's memory: the endorsement of every vote that reached it.
func (w *utbWorld4) keep(e *utbEnvelope) {
	v := e.decode(w.t).(*abdrc.VoteMsg)
	if v.UTB != nil && e.from != w.faulty {
		w.notef("round %d: the faulty root %d holds the signature of root %d on %s", e.round, w.faulty, e.from, w.name(v.UTB.Unsigned))
		addShare(w.held, v.UTB.Unsigned, e.from, v.UTB.Signature)
	}
}

// deliver hands one message in flight to its receiver.
func (w *utbWorld4) deliver(e *utbEnvelope) {
	if e.done {
		return
	}
	e.done = true
	w.wire = slices.DeleteFunc(w.wire, func(x *utbEnvelope) bool { return x == e })
	r := w.roots[e.to]
	if r.down {
		return
	}
	if e.to == w.faulty && e.kind == "vote" {
		w.keep(e)
	}
	if e.to == w.faulty {
		w.keepCertificates(e.decode(w.t))
	}
	if e.to == w.faulty && e.kind == "timeout" {
		w.heard = append(w.heard, e.decode(w.t).(*abdrc.TimeoutMsg))
	}
	r.handle(e.decode(w.t))
	r.settle()
}

// handle is one turn of the manager's loop for a received message.
func (r *utbRoot4) handle(msg any) {
	r.cm.refreshProposers()
	_ = r.cm.handleRootNetMsg(r.w.ctx, msg) // the loop logs a refused message and goes on
	if r.down {
		return
	}
	r.cm.timeoutUnknownLeader(r.w.ctx)
}

// settle runs the root until it has nothing of its own left to do: its own messages, its pacemaker's events, and the minimum length of its round.
func (r *utbRoot4) settle() {
	for !r.down {
		select {
		case event := <-r.cm.pacemaker.StatusEvents():
			r.cm.handlePacemakerEvent(r.w.ctx, event)
			r.cm.timeoutUnknownLeader(r.w.ctx)
			continue
		default:
		}
		if len(r.inbox) != 0 {
			msg := r.inbox[0]
			r.inbox = r.inbox[1:]
			r.handle(msg)
			continue
		}
		if paceMakerStatus(r.cm.pacemaker.status.Load()) == pmsRoundInProgress {
			r.cm.pacemaker.setState(r.w.ctx, pmsRoundMatured)
			continue
		}
		break
	}
	r.observe()
}

// resolved reports whether the root's committed state has left the endorsed handoff, by its commit or by its abort.
func (r *utbRoot4) resolved() bool {
	b, err := r.cm.blockStore().Block(r.cm.blockStore().CommittedRound())
	require.NoError(r.w.t, err)
	return b.ShardState.Control.Phase != "endorsed"
}

// entryOf is the entry of a committed control state, derived next to the code under test.
func (w *utbWorld4) entryOf(c *handoffstate.ControlState) ([]byte, handoffstate.OrderedHandoffRecord) {
	record, err := storage.DecodeOrderedHandoffRecord(c.RecordBytes)
	require.NoError(w.t, err)
	e, err := utb.BuildUnsigned(w.genesis, utb.FromWeightSet(5, 2, record.ActivationRound, w.body.Members, w.body.RootThreshold, w.body.StateSummary, w.body.ChangeRecordHash))
	require.NoError(w.t, err)
	raw, err := e.SigBytes()
	require.NoError(w.t, err)
	return raw, record
}

// requireFinalAncestor checks an honest signature at the moment it is made, from the chain the root voted on and without the code that decided: the block
// is empty, its own certificate is valid and commits a block of the voted chain that holds the handoff, and the entry is that handoff's.
func (r *utbRoot4) requireFinalAncestor(round uint64, entry []byte) {
	t, store := r.w.t, r.cm.blockStore()
	block, err := store.Block(round)
	require.NoError(t, err)
	require.True(t, block.BlockData.Payload.IsEmpty(), "an endorsement is signed with an empty block")
	require.NoError(t, block.BlockData.Qc.VerifyWith(r.trust))
	seal := block.BlockData.Qc.LedgerCommitInfo
	require.NotZero(t, seal.RootChainRoundNumber, "the certificate commits")
	final, err := store.Block(seal.RootChainRoundNumber)
	require.NoError(t, err)
	require.Equal(t, "committed", final.ShardState.Control.Phase, "what it commits holds the handoff")
	require.Equal(t, []byte(seal.Hash), []byte(final.RootHash))
	at := block
	for at.BlockData.Round > final.BlockData.Round {
		at, err = store.Block(at.BlockData.Qc.GetRound())
		require.NoError(t, err)
	}
	require.Equal(t, final.BlockData.Round, at.BlockData.Round, "it is an ancestor of the voted block")
	raw, record := r.w.entryOf(final.ShardState.Control)
	require.LessOrEqual(t, record.OrderedRound, seal.RootChainRoundNumber)
	require.Equal(t, raw, entry)
}

// eachCertificate visits every endorsement certificate inside a message, wherever the message keeps it.
func eachCertificate(v reflect.Value, visit func(*drctypes.UTBCertificate)) {
	switch v.Kind() {
	case reflect.Pointer:
		if v.IsNil() {
			return
		}
		if c, ok := v.Interface().(*drctypes.UTBCertificate); ok {
			visit(c)
			return
		}
		eachCertificate(v.Elem(), visit)
	case reflect.Struct:
		for i := range v.NumField() {
			if v.Type().Field(i).IsExported() {
				eachCertificate(v.Field(i), visit)
			}
		}
	case reflect.Slice:
		if v.Type().Elem().Kind() == reflect.Uint8 {
			return
		}
		for i := range v.Len() {
			eachCertificate(v.Index(i), visit)
		}
	case reflect.Map:
		for _, k := range v.MapKeys() {
			eachCertificate(v.MapIndex(k), visit)
		}
	}
}

// requireRecorded fails when a root sends an honest share the world has not recorded, so no share can leave by a way the property does not count.
func (w *utbWorld4) requireRecorded(msg any) {
	if v, ok := msg.(*abdrc.VoteMsg); ok && v.UTB != nil {
		if i := slices.IndexFunc(w.members, func(m utbchain.Member) bool { return m.ID == v.Author }); i != w.faulty {
			require.Contains(w.t, w.issued[string(v.UTB.Unsigned)], i, "a vote carries an unrecorded share")
		}
	}
	eachCertificate(reflect.ValueOf(msg), func(c *drctypes.UTBCertificate) {
		for i, m := range w.members {
			if _, ok := c.Signatures[m.ID]; ok && i != w.faulty {
				require.Contains(w.t, w.issued[string(c.Unsigned)], i, "a certificate carries an unrecorded share")
			}
		}
	})
}

// keepCertificates gives the faulty root the shares in the certificates it receives.
func (w *utbWorld4) keepCertificates(msg any) {
	eachCertificate(reflect.ValueOf(msg), func(c *drctypes.UTBCertificate) {
		for i, m := range w.members {
			if sig, ok := c.Signatures[m.ID]; ok && i != w.faulty {
				addShare(w.held, c.Unsigned, i, sig)
			}
		}
	})
}

// endorsement is the certificate the root has made durable as the second proof of the activation, or nil.
func (r *utbRoot4) endorsement() *drctypes.QuorumCert {
	qc, err := r.cm.blockStore().HandoffEndorsement(2)
	require.NoError(r.w.t, err)
	return qc
}

// installable checks the two certificates of the root's own package as an installation does.
func (r *utbRoot4) installable() error {
	head, path, record, err := r.cm.blockStore().HandoffCheckpoint()
	require.NoError(r.w.t, err)
	commit, endorsement, err := r.cm.handoffEndorsement(record, head.CommitQc)
	if err != nil {
		return err
	}
	cfg, err := r.trust.SigningConfig(1)
	require.NoError(r.w.t, err)
	_, _, err = handoff.VerifyActivationProof(handoff.OldCommitProof{Profile: handoffstate.D4Profile, Record: record, Control: *head.Control, ControlPath: path,
		CommitQC: commit, Endorsement: endorsement}, r.w.trust, cfg)
	return err
}

// settleEndorsement goes on from a committed handoff, with a synchronous network and clocks that run out only where the roots are stuck, until two
// honest roots hold the endorsement of the next entry durably.
func (w *utbWorld4) settleEndorsement() bool {
	done := func() bool {
		n := 0
		for _, r := range w.roots {
			if r.i != w.faulty && !r.down && r.endorsement() != nil {
				n++
			}
		}
		return n >= 2
	}
	for range 60 {
		for n := 0; n < 400 && len(w.wire) != 0; n++ {
			if n%8 == 0 && done() {
				return true
			}
			w.deliver(w.wire[0])
		}
		if done() {
			return true
		}
		w.timeout(0, 1, 2, 3)
	}
	return false
}

// requireEndorsed is the liveness half of the property: the committed handoff has its entry, signed by a quorum, and a client that has only the predecessor
// accepts it. A rule under which nobody ever signs fails here.
func (w *utbWorld4) requireEndorsed() {
	t := w.t
	t.Helper()
	require.True(t, w.settleEndorsement(), "the committed entry gets its quorum")
	for _, r := range w.roots {
		if r.i == w.faulty || r.down || r.endorsement() == nil {
			continue
		}
		c := r.endorsement().UTB
		require.Contains(t, w.committed, string(c.Unsigned))
		raw, err := utb.Signed(c.Unsigned, c.Signatures)
		require.NoError(t, err)
		e, err := types.DecodeRootTrustBaseV2(raw)
		require.NoError(t, err)
		require.NoError(t, e.VerifySuccessor(w.genesis))
		require.EqualValues(t, 1, r.entry.Tip().Epoch, "the entry is published by the installation, and nothing is installed here")
		require.NoError(t, r.installable())
	}
	require.NoError(t, w.check(w.issued))
	require.Empty(t, w.abandoned(w.issued), "no honest root ever signed another entry")
	w.requireSignedAfterTheCommit()
}

// requireSignedAfterTheCommit is the rule as a property of the outcome: the vote that can commit the handoff ordered in a round is of a later round, and the
// first signature on its entry is of a round after that vote.
func (w *utbWorld4) requireSignedAfterTheCommit() {
	require.NotEmpty(w.t, w.signings)
	for _, ordered := range w.committed {
		for _, s := range w.signings {
			require.Greater(w.t, s.round, ordered+1, "root %d signed the entry with a vote that could only commit the handoff", s.root)
		}
	}
}

// observe notes the committed handoff, if the root's committed state holds one.
func (r *utbRoot4) observe() {
	if r.down || r.i == r.w.faulty {
		return
	}
	root := r.cm.blockStore().CommittedRound()
	b, err := r.cm.blockStore().Block(root)
	require.NoError(r.w.t, err)
	c := b.ShardState.Control
	if c.Phase != "committed" {
		return
	}
	raw, record := r.w.entryOf(c)
	if _, ok := r.w.committed[string(raw)]; !ok {
		r.w.notef("root %d commits the handoff ordered in round %d: entry %s", r.i, record.OrderedRound, r.w.name(raw))
		r.w.committed[string(raw)] = record.OrderedRound
	}
}

// timeout lets the round clock of the root run out.
func (w *utbWorld4) timeout(roots ...int) {
	for _, i := range roots {
		r := w.roots[i]
		if r.down {
			continue
		}
		r.cm.pacemaker.setState(w.ctx, pmsRoundTimeout)
		r.settle()
	}
}

// pump delivers what pass admits, oldest first, with everything that follows from it, until nothing admitted is in flight.
func (w *utbWorld4) pump(pass func(*utbEnvelope) bool) {
	for n := 0; n < 5000; n++ {
		i := slices.IndexFunc(w.wire, pass)
		if i < 0 {
			return
		}
		w.deliver(w.wire[i])
	}
	w.t.Fatal("the network never becomes quiet")
}

// endRound times the round out at the given roots and delivers exactly their timeout votes of it, to everybody.
func (w *utbWorld4) endRound(round uint64, signers ...int) {
	w.timeout(signers...)
	w.pump(func(e *utbEnvelope) bool {
		return e.kind == "timeout" && e.round == round && slices.Contains(signers, e.from)
	})
}

func (r *utbRoot4) round() uint64 { return r.cm.pacemaker.GetCurrentRound() }

// utbRound is what the network and the clocks do in one round. Root i is bit i of a mask. A message that is not delivered in its round is
// delayed until the schedule ends.
type utbRound struct {
	proposal uint8 // who receives the round's proposal
	votes    uint8 // whose votes reach their next leader; one to the faulty root always arrives
	timeout  uint8 // whose clock runs out, with their timeout votes reaching everybody
}

const utbAll = 0b1111

func has(mask uint8, i int) bool { return mask&(1<<i) != 0 }

// play runs the schedule from the first round after the head.
func (w *utbWorld4) play(schedule []utbRound) { w.playFrom(0, schedule) }

// playFrom goes on with the schedule after its first rounds have been played.
func (w *utbWorld4) playFrom(done int, schedule []utbRound) {
	first := w.base + 1
	if w.o.signing.Scheme == votesig.SchemeDomainBound {
		first++ // the empty block that commits the head is in the round after it
	}
	for i, s := range schedule[done:] {
		round := first + uint64(done+i)
		toFaulty := func(e *utbEnvelope) bool { return e.kind == "vote" && e.to == w.faulty }
		w.pump(func(e *utbEnvelope) bool { return e.kind == "proposal" && e.round == round && has(s.proposal, e.to) })
		w.pump(func(e *utbEnvelope) bool {
			return toFaulty(e) || e.kind == "vote" && e.round == round && has(s.votes, e.from)
		})
		if s.timeout == 0 {
			continue
		}
		var signers []int
		for r := range w.roots {
			if has(s.timeout, r) {
				signers = append(signers, r)
			}
		}
		w.endRound(round, signers...)
		w.pump(toFaulty)
	}
}

// settleHandoff is the end of a schedule: the network is synchronous again. Everything delayed is delivered, oldest first, and clocks run out only
// where the roots are stuck, until two honest roots have committed the handoff's outcome and as many messages again have arrived as it takes the
// others to follow. A root that misses a block may stay behind: the retry timer of its state recovery is real time, which does not pass here.
func (w *utbWorld4) settleHandoff() bool {
	late := 0
	done := func() bool {
		n := 0
		for _, r := range w.roots {
			if r.i != w.faulty && !r.down && r.resolved() {
				n++
			}
		}
		if n >= 2 {
			late++
		}
		return late > 4 || n == 3
	}
	for range 60 {
		for n := 0; n < 400 && len(w.wire) != 0; n++ {
			if n%8 == 0 && done() {
				return true
			}
			w.deliver(w.wire[0])
		}
		if done() {
			return true
		}
		w.timeout(0, 1, 2, 3)
	}
	return false
}

// --- what is asked of a finished schedule ---

// shares is the checker's trace: the honest shares of the map and the faulty root's own signature on each of those entries.
func (w *utbWorld4) shares(of map[string]map[int]hex.Bytes) (out []utbEndorsementObservation) {
	id, err := w.genesis.EntryID()
	require.NoError(w.t, err)
	for _, unsigned := range slices.Sorted(func(yield func(string) bool) {
		for k := range of {
			if !yield(k) {
				return
			}
		}
	}) {
		claim := utbEndorsementClaim{predecessor: id, entry: sha256.Sum256([]byte(unsigned))}
		for i := range w.members {
			if _, ok := of[unsigned][i]; ok || i == w.faulty {
				out = append(out, utbEndorsementObservation{claim: claim, author: w.members[i].ID})
			}
		}
	}
	return out
}

// check is the property of #1493 over the given shares: an endorsement quorum exists only for the entry of a committed handoff.
func (w *utbWorld4) check(of map[string]map[int]hex.Bytes) error {
	id, err := w.genesis.EntryID()
	require.NoError(w.t, err)
	committed := map[utbEndorsementClaim]struct{}{}
	for unsigned := range w.committed {
		committed[utbEndorsementClaim{predecessor: id, entry: sha256.Sum256([]byte(unsigned))}] = struct{}{}
	}
	return checkUTBEndorsementHistory(map[[32]byte][]*types.NodeInfo{id: w.trust.RootNodes}, w.shares(of), committed)
}

// witness is the published form of an entry: the shares and the faulty root's own signature. It returns what a client that has the predecessor
// says about it.
func (w *utbWorld4) witness(unsigned string, shares map[int]hex.Bytes) error {
	m := w.members[w.faulty]
	own, err := m.Signer.SignBytes([]byte(unsigned))
	require.NoError(w.t, err)
	sigs := map[string]hex.Bytes{m.ID: own}
	for i, sig := range shares {
		sigs[w.members[i].ID] = sig
	}
	raw, err := utb.Signed([]byte(unsigned), sigs)
	require.NoError(w.t, err)
	e, err := types.DecodeRootTrustBaseV2(raw)
	require.NoError(w.t, err)
	return e.VerifySuccessor(w.genesis)
}

// abandoned returns the entries that are not of the committed handoff.
func (w *utbWorld4) abandoned(of map[string]map[int]hex.Bytes) (out []string) {
	for unsigned := range of {
		if _, ok := w.committed[unsigned]; !ok {
			out = append(out, unsigned)
		}
	}
	slices.Sort(out)
	return out
}
