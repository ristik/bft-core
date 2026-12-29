package vrschedule

import (
	"bytes"
	"crypto"
	"crypto/sha256"
	"math/big"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/continuity"
	"github.com/unicitynetwork/bft-core/core/continuity/quality"
	vrword "github.com/unicitynetwork/bft-core/core/encoding/word"
	"github.com/unicitynetwork/bft-core/core/epoch/format"
	rootregistry "github.com/unicitynetwork/bft-core/core/epoch/rules/registry"
	"github.com/unicitynetwork/bft-core/core/handoff/assignment"
	handoffmodel "github.com/unicitynetwork/bft-core/core/handoff/model"
	handoffstate "github.com/unicitynetwork/bft-core/core/handoff/state"
	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/core/rootrecords"
	"github.com/unicitynetwork/bft-core/core/rootrecords/recordcodec"
	"github.com/unicitynetwork/bft-core/evm/registry/admit"
	"github.com/unicitynetwork/bft-core/evm/registry/schema"
	"github.com/unicitynetwork/bft-core/internal/testutils/vrhandofffix"
	abhash "github.com/unicitynetwork/bft-go-base/hash"
	"github.com/unicitynetwork/bft-go-base/types"
	"github.com/unicitynetwork/bft-go-base/types/hex"
)

// governedLeaders is the leader policy of a governed network, with the leaders in plain turns.
type governedLeaders struct{ members []*types.NodeInfo }

func newGovernedLeaders(ids []assignment.Identity) governedLeaders {
	var l governedLeaders
	for _, id := range ids {
		l.members = append(l.members, &types.NodeInfo{NodeID: id.RootNodeID, SigKey: id.RootKey, Stake: id.Weight})
	}
	slices.SortFunc(l.members, func(a, b *types.NodeInfo) int { return strings.Compare(a.NodeID, b.NodeID) })
	return l
}

func (l governedLeaders) LeaderCommittee(uint64) ([]string, bool, error) {
	var ids []string
	for _, m := range l.members {
		ids = append(ids, m.NodeID)
	}
	return ids, true, nil
}

func (l governedLeaders) QualityRoot(uint64) (storage.QualityRoot, error) {
	return storage.QualityRoot{Policy: q3format.LeaderPolicyReputationV3, Members: l.members, Quorum: 3}, nil
}

func (l governedLeaders) QualityLeader(_ storage.QualityRoot, ring *rctypes.LeaderState, round uint64) (string, error) {
	return l.leader(ring, round), nil
}

func (l governedLeaders) leader(ring *rctypes.LeaderState, round uint64) string {
	return l.members[(round-ring.Start)%uint64(len(l.members))].NodeID
}

// child is an empty block after parent by its scheduled leader, or one with records. Every member signed the parent.
func (l governedLeaders) child(parent *storage.ExecutedBlock, time uint64, records [][]byte) *rctypes.BlockData {
	b := vrhandofffix.Child(parent, time, records)
	b.Author = l.leader(parent.ShardState.Leader, b.Round)
	b.Qc.Signatures = map[string]hex.Bytes{}
	for _, m := range l.members {
		b.Qc.Signatures[m.NodeID] = []byte{1}
	}
	return b
}

func governedSeats(t *testing.T, ids []assignment.Identity) []assignment.QualitySeat {
	var out []assignment.QualitySeat
	for _, id := range ids {
		m, err := vradmit.MemberOf(id)
		require.NoError(t, err)
		out = append(out, assignment.QualitySeat{Id: m.ID, Generation: m.Generation, Weight: m.Weight, RawWeight: m.RawWeight, RootNodeWord: m.RootNodeWord,
			RootKeyHash: m.RootKeyHash, EvmNodeWord: m.EVMNodeWord, EvmKeyHash: m.EVMKeyHash, Payee: common.Address(m.Payee), ExposureDigest: m.ExposureDigest,
			Principal: new(big.Int).Set(id.Principal)})
	}
	return out
}

// windowAssignment is the assignment that the service windows of a committee are kept for.
func windowAssignment(t *testing.T, ids []assignment.Identity) *quality.Assignment {
	t.Helper()
	var members []continuity.Member
	for _, id := range ids {
		members = append(members, continuity.Member{ID: continuity.StakingID(id.StakingID), RootNodeID: id.RootNodeID, RootKey: id.RootKey, EVMNodeID: id.EVMNodeID,
			EVMKey: id.EVMKey, Weight: id.Weight})
	}
	a, err := quality.NewAssignment(members)
	require.NoError(t, err)
	return a
}

// The backing principals of the members, and that of the member that has withdrawn a part.
const sitting, lowered = 19, 13

// nativeResult is a result that the registry makes of its own, over a committee of four that stays.
type nativeResult struct {
	interval string // the genesis value of the least time between two certified blocks
	kind     uint8  // of the only change
	payload  []byte
	least    uint8 // the smallest permitted committee
	// genesis are the bond unit, the minimum bond and the voting limit of the genesis, and policy those that the result was made with.
	genesis, policy [3]int64
	// the backing principals of the members, and that of the second member in the new committee
	sitting, second int64
}

// governedTiming is a network with service windows, whose registry made a result of its own for a timing record. Four members sit and the minimum
// is six meanwhile. One member has withdrawn a part of its principal since the last election.
func governedTiming(t *testing.T, interval string, payload []byte) (*registryExecutorFixture, governedLeaders) {
	t.Helper()
	stakes := [3]int64{1, 10, 10}
	return governedNative(t, nativeResult{interval: interval, kind: rootregistry.KindSetParameters, payload: payload, least: 6, genesis: stakes, policy: stakes,
		sitting: sitting, second: lowered})
}

func governedNative(t *testing.T, n nativeResult) (*registryExecutorFixture, governedLeaders) {
	t.Helper()
	var leaders governedLeaders
	setup := func(f *vrhandofffix.Fixture) {
		pdr := f.RC.Installed
		pdr.T2Timeout = 18 * time.Second
		pdr.PartitionParams[certification.RootRoundLengthParam] = "800ms"
		pdr.PartitionParams[certification.MinCertifiedBlockIntervalParam] = n.interval
		pdr.PartitionParams[assignment.QualityProfileParam] = "1"
		for i, name := range []string{assignment.QualityGenesisBondUnitParam, assignment.QualityGenesisMinBondParam, assignment.QualityGenesisVotingLimitParam} {
			pdr.PartitionParams[name] = strconv.FormatInt(n.genesis[i], 10)
		}
		weight := uint64(min(n.sitting, n.genesis[2]) / n.genesis[0])
		for _, v := range pdr.Validators {
			v.Stake = weight
		}
		for i := range f.K {
			f.K[i].Weight, f.K[i].RawWeight = weight, weight
			f.K[i].Principal = big.NewInt(n.sitting)
		}
		leaders = newGovernedLeaders(f.K)
		var err error
		pdr.PartitionParams[assignment.QualityGenesisPrincipalsParam], err = assignment.EncodeQualityGenesisPrincipals(0, f.K)
		require.NoError(t, err)
		f.J = sameMembers(f)
		f.J[1].Principal = big.NewInt(n.second)
		publishNative(t, f, n)
	}
	head := func(f *vrhandofffix.Fixture, b *storage.ExecutedBlock) {
		a := windowAssignment(t, f.K)
		state, err := quality.NewState(quality.TestProfile, b.BlockData.Epoch, a)
		require.NoError(t, err)
		summary, err := state.Summary(0, 0).Encode()
		require.NoError(t, err)
		// the head is the first ordinary block
		round := b.GetRound()
		ring, err := rctypes.NewLeaderState(b.RootHash, b.BlockData.Epoch, round, uint64(len(f.K)), round)
		require.NoError(t, err)
		id := func(round uint64) uint64 {
			for _, k := range f.K {
				if k.RootNodeID == leaders.leader(ring, round) {
					return new(big.Int).SetBytes(k.StakingID).Uint64()
				}
			}
			return 0
		}
		require.NoError(t, state.ApplyOrdinary(quality.OrdinaryChild{ParentRound: round - 1, ChildRound: round, ParentEpoch: 1, ChildEpoch: 1, Leader: id(round),
			NextCollector: id(round + 1)}))
		ring.Service = state.Encode()
		b.ShardState.Leader = ring
		b.BlockData.Author = leaders.leader(ring, b.GetRound())
		for _, si := range b.ShardState.States {
			require.Zero(t, si.TR.Epoch)
			si.Stat.Summary = summary
			si.PrevEpochStat, err = types.Cbor.Marshal(si.Stat)
			require.NoError(t, err)
			h := abhash.New(sha256.New())
			h.WriteRaw(si.PrevEpochStat)
			h.Write(si.Stat)
			si.TR.StatHash, err = h.Sum()
			require.NoError(t, err)
		}
	}
	f := newRegistryExecutorFixtureOver(t, nil, q3format.Q3ConfigGovernedGenesis, setup, head)
	f.Dep.StandingConsent = true
	f.RC.Deployment, f.intents.Deployment = f.Dep, f.Dep
	f.prepareStanding(t, true, nil)
	f.root = f.Root(f.world.Root(), 950, f.head)
	f.Orchestration = f.root.Orchestration
	f.open()
	var err error
	f.parent, err = f.store.Block(10)
	require.NoError(t, err)
	f.store.SetLeaderInputs(leaders)
	return f, leaders
}

// publishNative makes the output of f the result n of the registry, with the service result that goes with it.
func publishNative(t *testing.T, f *vrhandofffix.Fixture, n nativeResult) {
	t.Helper()
	changes := []rootregistry.RegistryChange{{ID: 4, Kind: uint64(n.kind), Payload: n.payload}}
	f.Out = f.Output(f.J, changes)
	s := &f.Out.State
	s.Limits = vrschema.CommitteeLimits{NMin: uint32(n.least), NTarget: uint32(n.least), NMax: 7}
	base, err := vrschema.ChangesDigestOf(changes)
	require.NoError(t, err)
	rate := func(num, den uint16) assignment.QualityRate { return assignment.QualityRate{Num: num, Den: den} }
	interval := assignment.QualityInterval{Rounds: 600, UcSeconds: 1200}
	q := assignment.QualityResult{Version: 1, Authority: uint8(continuity.Native), Mode: uint8(continuity.Routine), ResultId: f.R, Predecessor: s.Output.Predecessor,
		Attempt: s.Output.Attempt, Origin: vrword.Keccak([]byte("origin")), TrHash: vrword.Keccak([]byte("TR")), AcknowledgedDigest: assignment.AcknowledgedQualityDigest(f.K),
		Policy: assignment.QualityPolicy{PolicyId: 1, ModuleTag: vrword.Keccak([]byte("unicity.vr.pos-p85.v1")), EconomicDigest: vrword.Keccak([]byte("economics")), Profile: 1,
			Turns: 8, CollectorMin: 4, TurnMin: 4, HorizonFactor: 2, GapFactor: 4, GapOffset: 4, Regular: interval, EmergencyMin: interval, MinSeats: n.least, MaxSeats: 7, MaxOffers: 20,
			MaxLots: 1, BondUnit: big.NewInt(n.policy[0]), MinBond: big.NewInt(n.policy[1]), MaxVotingStake: big.NewInt(n.policy[2]), MaxVotes: 65536, ShareCap: rate(1, 4), PoorRate: rate(1, 2),
			HealthyRate: rate(7, 8), Turnover: rate(1, 4), OtherPoorMax: 1, RoutineDistance: rate(1, 2), RepairDistance: rate(2, 3), FirstExclusion: 2, MaxExclusion: 8,
			NewcomerDeferral: 1},
		Excluded: 0b0100, Departures: make([]uint8, len(f.K)), Primary: governedSeats(t, f.J), Recovery: governedSeats(t, f.K), BaseChanges: base}
	q.PolicyDigest, err = q.Policy.Digest()
	require.NoError(t, err)
	f.Out.Quality, err = q.Encode()
	require.NoError(t, err)
	o := &s.Output
	o.Native, o.ModuleTag, o.PolicyDigest = true, vrschema.RegistryNative, q.PolicyDigest
	o.SnapshotDigest, err = q.SnapshotDigest()
	require.NoError(t, err)
	o.ChangesDigest, err = q.ChangesDigest()
	require.NoError(t, err)
	o.OutputCommit = vrschema.OutputCommit(vrschema.OutputCommitInput{Network: s.Network, ChainID: f.Dep.ChainID, Registry: f.Dep.Registry, ResultID: f.R,
		Predecessor: o.Predecessor, Attempt: o.Attempt, ModuleTag: o.ModuleTag, Native: o.Native, SnapshotDigest: o.SnapshotDigest, PolicyDigest: o.PolicyDigest,
		MembersDigest: o.MembersDigest, KDigest: o.KDigest, ChangesDigest: o.ChangesDigest})
	f.Src.OutputCommit = append([]byte(nil), o.OutputCommit[:]...)
}

// certificate is a certificate of the block, signed by the committee, that commits the parent.
func (f *registryExecutorFixture) certificate(t *testing.T, parent, b *storage.ExecutedBlock) *rctypes.QuorumCert {
	t.Helper()
	vote := &rctypes.RoundInfo{Version: 1, RoundNumber: b.GetRound(), ParentRoundNumber: parent.GetRound(), Epoch: b.BlockData.Epoch, Timestamp: b.BlockData.Timestamp,
		CurrentRootHash: b.RootHash}
	hash, err := vote.Hash(crypto.SHA256)
	require.NoError(t, err)
	seal := &types.UnicitySeal{Version: 1, NetworkID: vrhandofffix.Network, RootChainRoundNumber: parent.GetRound(), Epoch: parent.BlockData.Epoch,
		Timestamp: parent.BlockData.Timestamp, PreviousHash: hash, Hash: parent.RootHash}
	message, err := seal.SigBytes()
	require.NoError(t, err)
	qc := &rctypes.QuorumCert{VoteInfo: vote, LedgerCommitInfo: seal, Signatures: map[string]hex.Bytes{}}
	for _, id := range f.K {
		qc.Signatures[id.RootNodeID], err = f.ByStaking(id.StakingID).RK.Signer.SignBytes(message)
		require.NoError(t, err)
	}
	return qc
}

// closedEpoch vouches for the closure of the epoch that a handoff ends.
type closedEpoch struct{ facts storage.ClosureFacts }

func (c closedEpoch) VerifyClosure([]byte, uint64, assignment.Deployment) (storage.ClosureFacts, error) {
	return c.facts, nil
}

// closure is the control that the first block after record must carry.
func (f *registryExecutorFixture) closure(t *testing.T, record handoffstate.OrderedHandoffRecord) rctypes.PosControl {
	t.Helper()
	facts := storage.ClosureFacts{ClosedEpoch: record.Epoch, BundleID: [32]byte{0xb0}, HRecordID: [32]byte{0x4a}, HRound: record.OrderedRound, TerminalRoot: [32]byte{0x7e},
		AssignmentID: [32]byte{0xa5}, Closed: f.K[:2], ExposureDigest: [32]byte{0xc5}, KeyHistoryDigest: [32]byte{0xc6}}
	bundle := []byte("bundle")
	require.NoError(t, f.store.OfferWitness(bundle))
	f.store.PosServices().Authority = closedEpoch{facts}
	return rctypes.PosControl{Registry: true, Network: vrhandofffix.Network, ChainID: f.Dep.ChainID, Custody: f.Dep.Registry, OrderingEpoch: record.Epoch + 1,
		OrderingRound: record.ActivationRound, Op: rctypes.OpCloseLiability,
		Close: &rctypes.CloseContext{ClosedEpoch: record.Epoch, BundleSemanticID: facts.BundleID}, WitnessHash: sha256.Sum256(bundle),
		Data: storage.ClosureData{AssignmentID: facts.AssignmentID, HRound: facts.HRound, HRecordID: facts.HRecordID, TerminalRoot: facts.TerminalRoot,
			ExposureDigest: facts.ExposureDigest, KeyHistoryDigest: facts.KeyHistoryDigest}.Encode()}
}

// nextEpoch commits h, installs the epoch that it orders, as a root does, and executes the first block of that epoch.
func (f *registryExecutorFixture) nextEpoch(t *testing.T, leaders governedLeaders, h *storage.ExecutedBlock, body q3format.BodyV3) *storage.ExecutedBlock {
	t.Helper()
	suffix := f.add(t, vrhandofffix.Child(h, h.BlockData.Timestamp, nil))
	_, err := f.store.ProcessQc(f.certificate(t, h, suffix))
	require.NoError(t, err)
	head, _, record, err := f.store.HandoffCheckpoint()
	require.NoError(t, err)
	require.Equal(t, h.GetRound(), head.Block.Round)
	control := h.ShardState.Control.Digest()
	_, genesis, err := q3format.SuccessorProjection(body, record, h.RootHash, control)
	require.NoError(t, err)
	anchor, err := f.store.InstallEpochAnchor(head, handoffmodel.VerifiedHandoff{RecordID: record.ID(), Record: record, Root: h.RootHash, ControlDigest: control,
		OrderRound: record.OrderedRound, CommitSealRound: h.GetRound(), Epoch: record.Epoch}, genesis)
	require.NoError(t, err)
	first := &rctypes.BlockData{Version: rctypes.VersionHandoff, Epoch: anchor.Epoch, Round: record.ActivationRound, Timestamp: h.BlockData.Timestamp + 60,
		Author: leaders.members[0].NodeID, Anchor: anchor,
		Payload: &rctypes.Payload{Version: rctypes.VersionHandoff, PosControls: []rctypes.PosControl{f.closure(t, record)}}}
	return f.add(t, first)
}

// certified lets a block certify input for the EVM shard.
type certified struct{ input *types.InputRecord }

func (c certified) VerifyIRChangeReq(uint64, *storage.ShardInfo, *rctypes.IRChangeReq) (*types.InputRecord, error) {
	return c.input, nil
}

// acknowledged is a block after parent, which commits first, in which the EVM shard certifies its first block of the new configuration.
func (f *registryExecutorFixture) acknowledged(t *testing.T, leaders governedLeaders, first, parent *storage.ExecutedBlock) *storage.ExecutedBlock {
	t.Helper()
	si := parent.ShardState.States[f.shard]
	input := *si.IR
	input.Epoch, input.RoundNumber = si.TR.Epoch, si.TR.Round
	input.PreviousHash, input.Hash, input.BlockHash = si.IR.Hash, bytes.Repeat([]byte{0x51}, 32), bytes.Repeat([]byte{0x52}, 32)
	request := &certification.BlockCertificationRequest{PartitionID: f.shard.PartitionID, NodeID: f.K[0].EVMNodeID, InputRecord: &input}
	require.NoError(t, request.Sign(f.ByStaking(f.K[0].StakingID).EK.Signer))
	b := leaders.child(parent, parent.BlockData.Timestamp+1, nil)
	b.Qc = f.certificate(t, first, parent)
	b.Payload.Requests = []*rctypes.IRChangeReq{{Partition: f.shard.PartitionID, CertReason: rctypes.Quorum, Requests: []*certification.BlockCertificationRequest{request}}}
	_, err := f.store.Add(b, certified{&input})
	require.NoError(t, err)
	built, err := f.store.Block(b.Round)
	require.NoError(t, err)
	return built
}

// The registry's own timing result passes the whole way at the roots: the plan, the proof, the admission, the trial of the next epoch in the block
// that orders it, its installation, and the acknowledgement by the EVM shard. The Boundary reports the verdict to the registry.
func TestNativeTimingResultThroughItsAcknowledgement(t *testing.T) {
	payload, record := contractTiming(t)
	for _, tc := range []struct {
		name, interval string
		rejected       uint16
	}{
		{"a permitted step", "8s", 0},
		{"too large a step", "3s", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, leaders := governedTiming(t, tc.interval, payload)
			genesis, err := storage.PaceAt(f.Orchestration, f.parent.ShardState.Control)
			require.NoError(t, err)
			plan, witness := f.planned(t)
			step := f.step(t, plan, f.parent, 11, witness)
			require.Len(t, step.Records, 2, step.Reason)
			h := f.add(t, leaders.child(f.parent, 1_010, step.Records))
			require.Equal(t, "committed", h.ShardState.Control.Phase)
			require.Equal(t, uint64(tc.rejected), uint64(rootStateOf(t, h).StagedBitmap))

			first := f.nextEpoch(t, leaders, h, plan.Body)
			pace, err := storage.PaceAt(f.Orchestration, first.ShardState.Control)
			require.NoError(t, err)
			require.Equal(t, genesis, pace)
			ids, _, err := f.Orchestration.AcknowledgedIdentities(f.shard.PartitionID, f.RC.Installed.ShardID, 1)
			require.NoError(t, err)
			require.EqualValues(t, lowered, ids[1].Principal.Uint64(), "the committee has the principal of the new reservation")

			idle := f.add(t, leaders.child(first, first.BlockData.Timestamp, nil))
			ack := f.acknowledged(t, leaders, first, idle)
			var boundary *recordcodec.Boundary
			for _, r := range ack.ShardState.Records {
				if r.Kind == rootrecords.KindBoundary {
					b, err := recordcodec.DecodeBoundary(r.Data)
					require.NoError(t, err)
					boundary = &b
				}
			}
			require.NotNil(t, boundary)
			require.False(t, boundary.Recovered)
			require.Equal(t, tc.rejected, boundary.RejectedBitmap)
			pace, err = storage.PaceAt(f.Orchestration, ack.ShardState.Control)
			require.NoError(t, err)
			if tc.rejected != 0 {
				require.Equal(t, genesis, pace)
				return
			}
			require.Equal(t, record, pace)
			require.Equal(t, genesis, *rootStateOf(t, ack).PrecedingTiming)
		})
	}
}
