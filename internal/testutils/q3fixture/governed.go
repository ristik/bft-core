package q3fixture

import (
	"bytes"
	"crypto"
	"crypto/sha256"
	"encoding/binary"
	"log/slog"
	"math/big"
	"slices"
	"sort"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/continuity"
	"github.com/unicitynetwork/bft-core/core/continuity/quality"
	vrword "github.com/unicitynetwork/bft-core/core/encoding/word"
	q3format "github.com/unicitynetwork/bft-core/core/epoch/format"
	epochtrust "github.com/unicitynetwork/bft-core/core/epoch/trust"
	"github.com/unicitynetwork/bft-core/core/handoff/assignment"
	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-go-base/types"
)

const governedGenesisWeight = 20

// governedIdentities gives the committees their staking identities: a member keeps the one it has, a newcomer takes a number no earlier
// handoff (epoch: the previous body's, 0 for the genesis) used.
func (f *Fixture) governedIdentities(t *testing.T, epoch uint64) {
	t.Helper()
	for i := range f.Incumbent {
		id := &f.Incumbent[i]
		if epoch == 0 {
			id.StakingID = binary.BigEndian.AppendUint64(make([]byte, 24), uint64(i+1))
		}
		id.Principal = new(big.Int).SetUint64(id.RawWeight)
	}
	for i := range f.Identities {
		id := &f.Identities[i]
		j := slices.IndexFunc(f.Incumbent, func(old assignment.Identity) bool { return old.RootNodeID == id.RootNodeID })
		if j >= 0 {
			id.StakingID = bytes.Clone(f.Incumbent[j].StakingID)
		} else {
			id.StakingID = binary.BigEndian.AppendUint64(make([]byte, 24), 100*epoch+uint64(len(f.Incumbent)+i+1))
		}
		id.Principal = new(big.Int).SetUint64(id.RawWeight)
	}
	slices.SortFunc(f.Identities, func(a, b assignment.Identity) int { return bytes.Compare(a.StakingID, b.StakingID) })
}

func (f *Fixture) governedGenesis(t *testing.T) {
	t.Helper()
	pin, err := assignment.EncodeQualityGenesisPrincipals(f.ShardConf.Epoch, f.Incumbent)
	require.NoError(t, err)
	f.ShardConf.PartitionParams[assignment.QualityGenesisPrincipalsParam] = pin
	require.NoError(t, assignment.ValidateQualityGenesisWeights(f.ShardConf, f.Incumbent))
}

func governedSeats(ids []assignment.Identity) []assignment.QualitySeat {
	seats := make([]assignment.QualitySeat, len(ids))
	for i, id := range ids {
		seats[i] = assignment.QualitySeat{
			Id: binary.BigEndian.Uint64(id.StakingID[24:]), Generation: id.Generation, Weight: id.Weight, RawWeight: id.RawWeight,
			RootNodeWord: vrword.Keccak([]byte(id.RootNodeID)), RootKeyHash: vrword.Keccak(id.RootKey),
			EvmNodeWord: vrword.Keccak([]byte(id.EVMNodeID)), EvmKeyHash: vrword.Keccak(id.EVMKey),
			Payee: [20]byte(id.OperatorPayee), ExposureDigest: vrword.Word(id.ExposureDigest), Principal: id.Principal,
		}
	}
	return seats
}

func (f *Fixture) governedResult(t *testing.T, c *assignment.Candidate, departed continuity.Departure) {
	t.Helper()
	interval := assignment.QualityInterval{Rounds: 30, UcSeconds: 60}
	policy := assignment.QualityPolicy{
		PolicyId: 1, ModuleTag: vrword.Keccak([]byte("unicity.vr.pos-p85.v1")), EconomicDigest: vrword.Keccak([]byte("economics")),
		Profile: 1, Turns: 8, CollectorMin: 4, TurnMin: 4, HorizonFactor: 2, GapFactor: 4, GapOffset: 4,
		Regular: interval, EmergencyMin: interval, MinSeats: 4, MaxSeats: 7, MaxOffers: 20, MaxLots: 1,
		BondUnit: big.NewInt(1), MinBond: big.NewInt(10), MaxVotingStake: big.NewInt(governedGenesisWeight), MaxVotes: 65536,
		ShareCap: assignment.QualityRate{Num: 1, Den: 4}, PoorRate: assignment.QualityRate{Num: 1, Den: 2},
		HealthyRate: assignment.QualityRate{Num: 7, Den: 8}, Turnover: assignment.QualityRate{Num: 1, Den: 4},
		OtherPoorMax: 1, RoutineDistance: assignment.QualityRate{Num: 1, Den: 2}, RepairDistance: assignment.QualityRate{Num: 2, Den: 3},
		FirstExclusion: 2, MaxExclusion: 8, NewcomerDeferral: 1,
	}
	pd, err := policy.Digest()
	require.NoError(t, err)
	result := assignment.QualityResult{
		Version: 1, Authority: uint8(continuity.ServicePoS), Mode: uint8(continuity.Routine),
		ResultId: vrword.Word(c.Authorization.ResultID), Predecessor: vrword.Word(c.Predecessor), Attempt: 1,
		Origin: vrword.Keccak([]byte("origin")), TrHash: vrword.Keccak([]byte("TR")), StatHash: vrword.Keccak([]byte("stat")),
		AcknowledgedDigest: assignment.AcknowledgedQualityDigest(f.Incumbent), EvidenceDigest: vrword.Keccak([]byte("evidence")),
		QueueDigest: vrword.Keccak([]byte("queue")), Policy: policy, PolicyDigest: pd,
		Departures: make([]uint8, len(f.Incumbent)), Primary: governedSeats(f.Identities), Recovery: governedSeats(f.Incumbent),
		BaseSnapshot: vrword.Word(c.Authorization.SnapshotDigest), BaseChanges: vrword.Keccak([]byte("changes")),
	}
	for i, id := range f.Incumbent {
		bit := uint16(1) << i
		if slices.ContainsFunc(f.Identities, func(next assignment.Identity) bool { return bytes.Equal(next.StakingID, id.StakingID) }) {
			result.Classes.Healthy |= bit
		} else {
			result.Classes.Poor |= bit
			result.Classes.PoorEvm |= bit
			result.Departures[i] = uint8(continuity.PoorService)
			if departed != 0 {
				result.Departures[i] = uint8(departed)
			}
		}
	}
	if result.Classes.Poor == 0 {
		// Native governance can repair the configured size range without
		// replacing the incumbent committee.
		result.Authority = uint8(continuity.Native)
		result.Policy.MinSeats = 5
		result.PolicyDigest, err = result.Policy.Digest()
		require.NoError(t, err)
		pd = result.PolicyDigest
		result.BaseSnapshot, result.StatHash, result.EvidenceDigest, result.QueueDigest = vrword.Word{}, vrword.Word{}, vrword.Word{}, vrword.Word{}
		result.Classes = assignment.QualityClasses{}
	}
	raw, err := result.Encode()
	require.NoError(t, err)
	snapshot, err := result.SnapshotDigest()
	require.NoError(t, err)
	c.Authorization.SnapshotDigest, c.Authorization.Policies = snapshot[:], pd[:]
	require.NoError(t, c.AttachQuality(assignment.QualityStandingVersion, raw))
}

// governedClosingState builds the exact native pair of the issuing committee
// and its bounded leader state. The fixture's real QC and UTB endorsement
// subsequently authenticate both leaves.
func (f *Fixture) governedClosingState(t *testing.T, si *storage.ShardInfo, history *q3format.History) *rctypes.LeaderState {
	t.Helper()
	entry := history.Tip()
	ids := f.Incumbent
	members := make([]continuity.Member, len(ids))
	var voters []uint64
	var committee []string
	for i, id := range ids {
		members[i] = continuity.Member{ID: continuity.StakingID(id.StakingID), RootNodeID: id.RootNodeID, RootKey: id.RootKey, EVMNodeID: id.EVMNodeID, EVMKey: id.EVMKey, Weight: id.Weight}
		voters = append(voters, binary.BigEndian.Uint64(id.StakingID[24:]))
		committee = append(committee, id.RootNodeID)
	}
	a, err := quality.NewAssignment(members)
	require.NoError(t, err)
	live, err := quality.NewState(quality.TestProfile, entry.Epoch(), a)
	require.NoError(t, err)
	initial := quality.Record{Summary: live.Summary(si.TR.Epoch, 0)}
	previous := initial
	first := max(uint64(2), entry.Start())
	bodyID := entry.BodyID()
	ring, err := rctypes.NewLeaderState(bodyID[:], entry.Epoch(), first, uint64(a.Size()), first)
	require.NoError(t, err)
	sort.Strings(committee)
	bitmap, err := rctypes.LeaderBitmap(committee, committee)
	require.NoError(t, err)
	for r := first; r <= f.CommitSealRound; r++ {
		event := quality.OrdinaryChild{ParentRound: r - 1, ChildRound: r, ParentEpoch: entry.Epoch(), ChildEpoch: entry.Epoch(), ParentOrdinary: r != first, Leader: voters[(r-first)%uint64(len(voters))], NextCollector: voters[(r-first+1)%uint64(len(voters))], ParentVoters: voters}
		require.NoError(t, live.ApplyOrdinary(event))
		if r != first {
			author := ids[(r-first)%uint64(len(ids))].RootNodeID
			ring, err = ring.Next(r, bitmap, uint64(sort.SearchStrings(committee, author)+1))
			require.NoError(t, err)
		}
	}
	current := quality.Record{Summary: live.Summary(si.TR.Epoch, f.CommitSealRound)}
	encoded, err := quality.EncodePair(previous, current)
	require.NoError(t, err)
	pair, err := quality.DecodePair(encoded)
	require.NoError(t, err)
	si.PrevEpochStat = pair.PreviousBytes()
	si.Stat.Summary, err = current.Summary.Encode()
	require.NoError(t, err)
	hash := pair.StatHash()
	si.TR.StatHash = hash[:]
	ring.Service = live.Encode()
	return ring
}

// SuccessorQualityCertificate produces the reset authorization named by H,
// using the new epoch's actual native seal signatures and tree paths.
func (f *Fixture) SuccessorQualityCertificate(t *testing.T) (*certification.CertificationResponse, *types.PartitionDescriptionRecord) {
	t.Helper()
	entry := f.History.Tip()
	pdr, err := epochtrust.Activate(f.Successor, entry.Start())
	require.NoError(t, err)
	current, err := storage.NewShardInfo(pdr, crypto.SHA256, f.Identities)
	require.NoError(t, err)
	old := f.Snapshot.ShardInfo[0]
	current.IR, current.RootHash, current.TR.Round = old.IR, old.RootHash, old.IRTR.Round+1
	current.AssignmentStart = current.TR.Round
	current.PrevEpochFees, err = types.Cbor.Marshal(old.Fees)
	require.NoError(t, err)
	fees, err := types.Cbor.Marshal(current.Fees)
	require.NoError(t, err)
	feeHash := sha256.Sum256(append(bytes.Clone(current.PrevEpochFees), fees...))
	current.TR.FeeHash = feeHash[:]
	members := make([]continuity.Member, len(f.Identities))
	for i, id := range f.Identities {
		members[i] = continuity.Member{ID: continuity.StakingID(id.StakingID), RootNodeID: id.RootNodeID, RootKey: id.RootKey, EVMNodeID: id.EVMNodeID, EVMKey: id.EVMKey, Weight: id.Weight}
	}
	a, err := quality.NewAssignment(members)
	require.NoError(t, err)
	state, err := quality.NewState(quality.TestProfile, entry.Epoch(), a)
	require.NoError(t, err)
	closing, err := quality.DecodePair(old.LastQualityPair)
	require.NoError(t, err)
	pair, err := closing.ResetSummary(state.Summary(pdr.Epoch, 0))
	require.NoError(t, err)
	current.PrevEpochStat = pair.PreviousBytes()
	current.Stat.Summary, err = pair.Current().Summary.Encode()
	require.NoError(t, err)
	digest := pair.StatHash()
	current.TR.StatHash = digest[:]
	// H commits the exact TR, including the scheduled leader. Select the
	// sole matching preimage rather than duplicating the leader algorithm.
	matched := false
	for _, v := range pdr.Validators {
		current.TR.Leader = v.NodeID
		trHash, err := current.TR.Hash()
		require.NoError(t, err)
		if bytes.Equal(trHash, f.Proof.Record.SuccessorTRHash) {
			matched = true
			break
		}
	}
	require.True(t, matched, "H must name the successor reset TR")
	key := types.PartitionShardID{PartitionID: pdr.PartitionID, ShardID: pdr.ShardID.Key()}
	states := storage.ShardStates{States: map[types.PartitionShardID]*storage.ShardInfo{key: current}, Changed: storage.ShardSet{key: {}}}
	tree, _, err := states.UnicityTree(crypto.SHA256)
	require.NoError(t, err)
	next := *f
	next.OldNodes = f.NewNodes
	cfg, err := f.History.Signing(entry.Epoch())
	require.NoError(t, err)
	qc := next.certify(t, cfg, entry.Epoch(), entry.Start()+1, len(f.NewNodes), f.Snapshot.Block.Timestamp+1, tree.RootHash())
	block := &storage.ExecutedBlock{HashAlgo: crypto.SHA256, RootHash: tree.RootHash(), ShardState: states}
	crs, err := block.GenerateCertificates(qc, states.Changed, slog.New(slog.DiscardHandler))
	require.NoError(t, err)
	require.Len(t, crs, 1)
	hash, err := pdr.Hash(crypto.SHA256)
	require.NoError(t, err)
	require.NoError(t, crs[0].UC.Verify(entry.Projection(), crypto.SHA256, pdr.PartitionID, pdr.ShardID, hash))
	return crs[0], pdr
}
