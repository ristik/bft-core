package storage_test

import (
	"bytes"
	"crypto"
	"crypto/sha256"
	"errors"
	"fmt"
	"sort"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	vrword "github.com/unicitynetwork/bft-core/core/encoding/word"
	"github.com/unicitynetwork/bft-core/core/epoch/format"
	"github.com/unicitynetwork/bft-core/core/epoch/rules"
	rootregistry "github.com/unicitynetwork/bft-core/core/epoch/rules/registry"
	rulesupport "github.com/unicitynetwork/bft-core/core/epoch/rules/support"
	"github.com/unicitynetwork/bft-core/core/epoch/trust"
	handoffassign "github.com/unicitynetwork/bft-core/core/handoff/assignment"
	handoffstate "github.com/unicitynetwork/bft-core/core/handoff/state"
	handoffview "github.com/unicitynetwork/bft-core/core/handoff/view"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/core/rootrecords"
	"github.com/unicitynetwork/bft-core/core/rootrecords/recordcodec"
	"github.com/unicitynetwork/bft-core/internal/testutils/nodeid"
	abcrypto "github.com/unicitynetwork/bft-go-base/crypto"
	"github.com/unicitynetwork/bft-go-base/types"
)

// The VR-mode executor fixture supplies certified registry facts through the
// existing proof authority. Its signed readiness and canonical candidate bytes
// exercise root execution, retention, commit and replay.

const (
	vxNetwork = 5
	vxEVM     = 8
)

var (
	vxVRCode = vrword.Keccak([]byte("vr code"))
	vxShard  = types.PartitionShardID{PartitionID: vxEVM, ShardID: types.ShardID{}.Key()}
)

type vxKey struct {
	signer abcrypto.Signer
	pub    []byte
}

func vxMkKey(t testing.TB, seed byte) vxKey {
	s, err := abcrypto.NewInMemorySecp256K1SignerFromKey(bytes.Repeat([]byte{seed}, 32))
	require.NoError(t, err)
	v, err := s.Verifier()
	require.NoError(t, err)
	pub, err := v.MarshalPublicKey()
	require.NoError(t, err)
	return vxKey{signer: s, pub: pub}
}

type vxMember struct {
	root, evm string
	rk, ek    vxKey
}

type vxFixture struct {
	t                            *testing.T
	schedule                     []rules.Activation // the committed schedule of the genesis root state
	dep                          rootregistry.Deployment
	members                      map[uint64]vxMember
	current                      *types.PartitionDescriptionRecord
	k, j                         []handoffassign.Identity
	kRoot                        []trust.RootMember
	succ                         *types.PartitionDescriptionRecord
	body                         [32]byte // the current (predecessor) body
	baseHash                     [32]byte
	r                            vrword.Word
	cand                         rootregistry.CandidateV6
	candRaw                      []byte
	q3                           q3format.BodyV3
	intent                       [32]byte
	tb                           []byte
	parentEV                     []byte // the EVM block hash the Prepare binds
	stateRoot                    [32]byte
	progress                     uint64 // the SealRegistry's progress in the VR state
	attempt                      uint64 // the root attempt the candidate, its PoPs, the body and the receipts are for
	freezeError, retirementError error
	verdicts                     map[uint64]uint64
	// extraChanges are bound after the CommitteeLimits change; extraShards are non-EVM shards installed and acknowledged next to the EVM
	// shard (the live partition configuration tests, VT-06d/e).
	extraChanges []rootregistry.RegistryChange
	timing       *rootregistry.RegistryChange // the only change of the result, in place of all others
	extraShards  []*types.PartitionDescriptionRecord

	auth       *storage.TestVRAuthority
	intents    *vxIntents
	svc        *storage.PosServices
	witnesses  vxWitnesses
	candidates vxCandidates
	orch       storage.Orchestration
}

type vxWitnesses map[[32]byte][]byte

func (w vxWitnesses) Witness(h [32]byte) ([]byte, error) { return w[h], nil }

type vxCandidates map[string][]byte

func (c vxCandidates) HandoffCandidate(id []byte) ([]byte, error) { return c[string(id)], nil }

// HandoffVRCandidate is the canonical candidate v6 retained beside the v5 view, as the store retains an admitted Freeze v5.
func (c vxCandidates) HandoffVRCandidate(id []byte) ([]byte, error) { return c["v6:"+string(id)], nil }

type vxNoClosures struct{}

func (vxNoClosures) VerifyClosure([]byte, uint64, handoffassign.Deployment) (storage.ClosureFacts, error) {
	return storage.ClosureFacts{}, storage.ErrPosControlRefused
}

// vxIntents is the VT-05b intent derivation the executor consults: the fixture's intent while derivable, recording the queries.
type vxIntents struct {
	in      storage.VRIntent
	ok      bool
	queries []storage.VRIntentQuery
	err     error
}

func (i *vxIntents) Intent(q storage.VRIntentQuery) (storage.VRIntent, bool, error) {
	i.queries = append(i.queries, q)
	return i.in, i.ok, i.err
}

func (i *vxIntents) IntentCached(q storage.VRIntentQuery) (storage.VRIntent, bool, error) {
	return i.Intent(q)
}

func vxStakingID(id uint64) []byte { w := vrword.U64(id); return w[:] }

func (f *vxFixture) identity(id uint64) handoffassign.Identity {
	m := f.members[id]
	var payee [20]byte
	payee[0], payee[19] = 0x9a, byte(id)
	staking := vrword.U64(id)
	exp := vrword.Keccak(f.r[:], staking[:])
	return handoffassign.Identity{StakingID: vxStakingID(id), Generation: 1, RootNodeID: m.root, RootKey: m.rk.pub, EVMNodeID: m.evm, EVMKey: m.ek.pub,
		Weight: 1, RawWeight: 1, OperatorPayee: payee[:], ExposureDigest: exp[:]}
}

func vxRoots(ids []handoffassign.Identity) []trust.RootMember {
	out := make([]trust.RootMember, 0, len(ids))
	for _, i := range ids {
		out = append(out, trust.RootMember{NodeID: i.RootNodeID, Key: i.RootKey, Weight: i.Weight})
	}
	sort.Slice(out, func(a, b int) bool { return out[a].NodeID < out[b].NodeID })
	return out
}

func newVXFixture(t *testing.T) *vxFixture { return newVXFixtureWith(t, nil) }

// newVXFixtureWith is the fixture with further parameters of the EVM shard.
func newVXFixtureWith(t *testing.T, params map[string]string) *vxFixture {
	f := &vxFixture{t: t, members: map[uint64]vxMember{}, body: [32]byte{1}, parentEV: bytes.Repeat([]byte{0xe7}, 32), progress: 500}
	f.dep = rootregistry.Deployment{RootNetwork: vxNetwork, NetworkWord: vrword.Keccak([]byte("net")), ChainID: vrword.U64(3), Registry: [20]byte{0xff, 19: 3},
		RegistryCode: vxVRCode}
	f.r = vrword.Keccak([]byte("result R"))
	for i := uint64(1); i <= 5; i++ {
		f.members[i] = vxMember{root: nodeid.Named("r" + string(rune('0'+i))), evm: nodeid.Named(string(rune('a' + i - 1))), rk: vxMkKey(t, byte(i)), ek: vxMkKey(t, byte(20+i))}
	}
	var infos []*types.NodeInfo
	for i := uint64(1); i <= 4; i++ {
		f.k = append(f.k, f.identity(i))
		infos = append(infos, &types.NodeInfo{NodeID: f.members[i].evm, SigKey: f.members[i].ek.pub, Stake: 1})
	}
	f.current = &types.PartitionDescriptionRecord{Version: 1, NetworkID: vxNetwork, PartitionID: vxEVM, PartitionTypeID: trust.EVMPartitionTypeID,
		TypeIDLen: 8, UnitIDLen: 256, T2Timeout: 5 * time.Second, Epoch: 3, EpochStart: 11,
		PartitionParams: map[string]string{"chain": "1", storage.ParamContinuityMaxDist: "1/2"}, Validators: infos}
	for k, v := range params {
		f.current.PartitionParams[k] = v
	}
	f.kRoot = vxRoots(f.k)
	kd, err := handoffassign.IdentitiesDigest(f.k)
	require.NoError(t, err)
	f.baseHash, err = handoffassign.AssignmentHash(f.current, kd)
	require.NoError(t, err)
	var succInfos []*types.NodeInfo
	for _, i := range []uint64{1, 2, 3, 5} {
		f.j = append(f.j, f.identity(i))
		succInfos = append(succInfos, &types.NodeInfo{NodeID: f.members[i].evm, SigKey: f.members[i].ek.pub, Stake: 1})
	}
	f.succ, err = trust.NewSuccessor(f.current, succInfos)
	require.NoError(t, err)
	f.build()
	return f
}

// build signs the candidate, derives VR's output record from it, writes the VR state and the successor body, and wires the services.
func (f *vxFixture) build() {
	t := f.t
	exposure, err := handoffassign.ExposureCommit(f.k)
	require.NoError(t, err)
	snap, pol := vrword.Keccak([]byte("snapshot")), vrword.Keccak([]byte("policy"))
	address := vrword.AddrWord(f.dep.Registry)
	cd := vrword.Keccak(address[:], f.dep.RegistryCode[:])
	auth := &handoffassign.Authorization{Network: vxNetwork, Chain: 1, Contracts: cd[:], ResultID: f.r[:], SnapshotDigest: snap[:],
		BaseRootBodyID: f.body[:], BaseAssignmentHash: f.baseHash[:], K: f.k, ExposureDigest: exposure[:], Policies: pol[:]}
	jd, err := handoffassign.IdentitiesDigest(f.j)
	require.NoError(t, err)
	ctx := handoffassign.PoPContext{Network: vxNetwork, Predecessor: f.body, Identities: jd, Attempt: f.attempt}
	var pops []handoffassign.PoP
	for _, v := range f.succ.Validators {
		for _, m := range f.members {
			if m.evm == v.NodeID {
				p, err := handoffassign.SignPoP(m.ek.signer, ctx, f.succ, v.NodeID)
				require.NoError(t, err)
				pops = append(pops, p)
			}
		}
	}
	assignment, err := types.Cbor.Marshal(f.succ)
	require.NoError(t, err)
	old, err := trust.PDRHash(f.current)
	require.NoError(t, err)
	var bindings []trust.Binding
	for _, i := range f.j {
		bindings = append(bindings, trust.Binding{RootNodeID: i.RootNodeID, EVMNodeID: i.EVMNodeID})
	}
	sort.Slice(bindings, func(a, b int) bool { return bindings[a].RootNodeID < bindings[b].RootNodeID })
	limits, err := rootregistry.EncodeChange(rootregistry.KindCommitteeLimits, uint64(3), uint64(4), uint64(7))
	require.NoError(t, err)
	f.cand = rootregistry.CandidateV6{Version: rootregistry.CandidateV6Version, Kind: handoffassign.KindPrimary, Network: vxNetwork, Predecessor: f.body[:], Attempt: f.attempt,
		RootMembers: vxRoots(f.j), OldShardEpoch: f.current.Epoch, OldActiveHash: old[:], Assignment: assignment, PoPs: pops, Bindings: bindings,
		Identities: f.j, Authorization: auth, SourceRef: f.r[:], RegistryChanges: append([]rootregistry.RegistryChange{{ID: 4, Kind: uint64(rootregistry.KindCommitteeLimits), Payload: limits}}, f.extraChanges...)}
	if f.timing != nil {
		f.cand.RegistryChanges = []rootregistry.RegistryChange{*f.timing}
	}
	f.candRaw, err = f.cand.Encode()
	require.NoError(t, err)
	f.verdicts = make(map[uint64]uint64, len(f.cand.RegistryChanges))
	for _, change := range f.cand.RegistryChanges {
		f.verdicts[change.ID] = change.Verdict
	}
	f.certifyState()

	// the successor body the intent derives: it commits to the certified candidate (D4 candidate context) and links to the current body
	members := trust.WeightSet{}
	for _, i := range f.j {
		members = append(members, trust.Member{StakingID: string(i.StakingID), NodeID: i.RootNodeID, ConsensusKey: i.RootKey, Weight: i.Weight})
	}
	cdig := sha256.Sum256(f.candRaw)
	f.q3 = q3format.BodyV3{Network: vxNetwork, Epoch: 2, EarliestActivation: 5, Members: members, RootThreshold: 3, PredecessorHash: bytes.Repeat([]byte{0x11}, 32),
		StateSummary: bytes.Repeat([]byte{0x22}, 32), Config: q3format.Q3Config(vxNetwork, [32]byte{0x99})}
	f.q3.ChangeRecordHash = handoffstate.D4CandidateContextHash(vxNetwork, f.body[:], f.attempt, cdig[:], f.q3.EarliestActivation)
	f.intent = sha256.Sum256([]byte("intent"))
	f.tb = []byte("successor trust base")

	f.auth = &storage.TestVRAuthority{Pred: f.body[:], Root: f.kRoot, Link: f.q3.PredecessorHash}
	f.intents = &vxIntents{in: storage.VRIntent{Digest: f.intent, AnchorUCTime: 1_000, Body: f.q3, TrustBase: f.tb}, ok: true}
	f.witnesses = vxWitnesses{}
	f.candidates = vxCandidates{}
	f.svc = &storage.PosServices{Authority: vxNoClosures{}, Witnesses: f.witnesses,
		Registry: &storage.VRServices{Deployment: f.dep, State: vxAuthority{f}, Intents: f.intents}}
	f.orch = storage.NewMockOrchestrationForTest(func(uint64) (map[types.PartitionShardID]*types.PartitionDescriptionRecord, error) {
		confs := map[types.PartitionShardID]*types.PartitionDescriptionRecord{vxShard: f.current}
		for _, p := range f.extraShards {
			confs[types.PartitionShardID{PartitionID: p.PartitionID, ShardID: p.ShardID.Key()}] = p
		}
		return confs, nil
	}, func() ([]handoffassign.Identity, [32]byte) { return f.k, f.baseHash })
}

// certifyState makes the proof input change when the certified progress moves.
func (f *vxFixture) certifyState() {
	progress := vrword.U64(f.progress)
	f.stateRoot = sha256.Sum256(append(bytes.Clone(f.r[:]), progress[:]...))
}

type vxAuthority struct{ f *vxFixture }

var (
	errTestRegistryVerdict    = fmt.Errorf("%w: the registry authority refused the verdict", rootregistry.ErrAdmission)
	errTestRegistryReject     = fmt.Errorf("%w: the result is not due", storage.ErrVRControlRefused)
	errTestRegistryRetirement = fmt.Errorf("%w: retirement is not requested", storage.ErrVRControlRefused)
)

func (a vxAuthority) VerifyOutput(freeze handoffview.FreezeV5, root [32]byte, evmAcked bool, parent func(vrword.Word) (storage.VRFreezeFacts, error)) (storage.VerifiedVRFreeze, error) {
	var verified storage.VerifiedVRFreeze
	c, err := rootregistry.DecodeCandidateV6(freeze.Candidate)
	if err != nil {
		return verified, errors.Join(storage.ErrVRFreeze, storage.ErrHandoffRecord, err)
	}
	if !evmAcked && c.Supersedes == nil {
		return verified, storage.ErrAssignmentAckPending
	}
	if !bytes.Equal(freeze.Witness, root[:]) {
		return verified, errors.Join(storage.ErrVRFreeze, storage.ErrHandoffRecord)
	}
	verified.Result, verified.Supersedes = vrword.Word(c.SourceRef), c.Supersedes
	facts, err := parent(verified.Result)
	if err != nil {
		return verified, err
	}
	if facts.Resolved || a.f.freezeError != nil {
		return verified, errors.Join(storage.ErrVRFreeze, storage.ErrHandoffRecord, a.f.freezeError)
	}
	if freeze.Certificate.Assembly.Slot > facts.CommittedView {
		return verified, errors.Join(storage.ErrVRFreeze, storage.ErrHandoffRecord)
	}
	if err := rootregistry.VerifyCandidateRules(c, facts.Verify, facts.Lifecycle); err != nil {
		return verified, errors.Join(storage.ErrHandoffRecord, storage.ErrVRFreeze, err)
	}

	// The test supplies the verified verdicts. The executor must apply those
	// values to retention, staging, installation and the acknowledgement.
	for i, change := range c.RegistryChanges {
		if verdict, ok := a.f.verdicts[change.ID]; ok && change.Verdict != verdict {
			return verified, errors.Join(storage.ErrHandoffRecord, errTestRegistryVerdict)
		}
		if change.Verdict != uint64(rootregistry.VerdictAccepted) {
			verified.RejectedBitmap |= 1 << i
			continue
		}
		switch uint8(change.Kind) {
		case rootregistry.KindSetParameters:
			record, err := rootregistry.TimingRecord(change.Payload)
			if err == nil {
				err = facts.Fold.CheckTiming(record)
			}
			if err != nil {
				return verified, errors.Join(storage.ErrHandoffRecord, err)
			}
			verified.Timing = &record
		case rootregistry.KindReplaceAggregator, rootregistry.KindUpdatePartition:
			v, err := rootregistry.DecodeChangePayload(uint8(change.Kind), change.Payload)
			if err != nil {
				return verified, err
			}
			key := rootregistry.ShardKey{Partition: uint32(v[0].(uint64)), Shard: string(v[1].([]byte))}
			if !facts.Acked[key] {
				return verified, errors.Join(storage.ErrHandoffRecord, rootregistry.ErrAckGate)
			}
		case rootregistry.KindScheduleActivation:
			v, err := rootregistry.DecodeChangePayload(uint8(change.Kind), change.Payload)
			if err != nil {
				return verified, err
			}
			verified.Schedule = append(verified.Schedule, rules.Activation{RuleID: v[0].(vrword.Word), ReleaseDigest: v[1].(vrword.Word),
				RootEpoch: v[2].(uint64), NotBeforeUcTime: v[3].(uint64), State: rules.ActActive, ChangeID: change.ID})
		}
	}

	var receipts []q3format.Receipt
	for i, readiness := range freeze.Certificate.Readiness {
		receipt, err := handoffview.ReadinessReceipt(readiness.Receipt, c.Identities[i].RootNodeID)
		if err != nil {
			return verified, err
		}
		receipts = append(receipts, receipt)
		verified.Support, err = verified.Support.Add(readiness.Commitments...)
		if err != nil {
			return verified, err
		}
	}
	verified.KSupport, err = verified.KSupport.Add(freeze.RuleSupport.Fresh...)
	if err != nil {
		return verified, err
	}
	verified.Receipts, verified.RetentionError = q3format.EncodeReceipts(receipts)
	if verified.RetentionError == nil {
		verified.V5, verified.RetentionError = rootregistry.V5Of(c).Encode()
	}
	return verified, nil
}

func (a vxAuthority) VerifyReject(witness []byte, root [32]byte, context storage.VRRejectContext, _ func() ([]handoffassign.Identity, []handoffassign.Identity, error)) (uint64, error) {
	expiry := uint64(100 + testVRLifetime)
	if !bytes.Equal(witness, root[:]) || context.Record.ResultID != a.f.r || context.Record.Reason != recordcodec.RejExpired || a.f.progress < expiry {
		return 0, errTestRegistryReject
	}
	return expiry, nil
}

func (a vxAuthority) VerifyRetirement(witness []byte, root [32]byte, _ recordcodec.HolderRetirement, _ uint64, _ bool) (uint64, error) {
	if !bytes.Equal(witness, root[:]) {
		return 0, storage.ErrVRControlRefused
	}
	return 5, a.f.retirementError
}

func (f *vxFixture) signer(id []byte) vxKey {
	for i, m := range f.members {
		if bytes.Equal(vxStakingID(i), id) {
			return m.rk
		}
	}
	f.t.Fatalf("no member %x", id)
	return vxKey{}
}

// readiness signs one member's readiness for the assembly of view slot.
func (f *vxFixture) readiness(i handoffassign.Identity, slot uint64, cs []rulesupport.SupportCommitment) handoffview.Readiness {
	t := f.t
	k := f.signer(i.StakingID)
	cd := sha256.Sum256(f.candRaw)
	bodyID := f.q3.Identity()
	rcpt, err := q3format.SignReceipt(q3format.ContextFor(f.q3, f.attempt, cd), i.RootNodeID, k.signer)
	require.NoError(t, err)
	enc, err := handoffview.EncodeReadinessReceipt(rcpt)
	require.NoError(t, err)
	rs, err := handoffview.RuleSupportDigest(cs)
	require.NoError(t, err)
	tbs, err := k.signer.SignBytes(f.tb)
	require.NoError(t, err)
	r := handoffview.Readiness{IntentDigest: f.intent[:], Slot: slot, CandidateDigest: cd[:], BodyID: bodyID[:], RuleSupportDigest: rs[:], Commitments: cs,
		Receipt: enc, TrustBaseSig: tbs}
	env, err := r.EnvelopeBytes()
	require.NoError(t, err)
	r.EnvelopeSig, err = k.signer.SignBytes(env)
	require.NoError(t, err)
	return r
}

// commitment is a support commitment of i's exact binding for rule.
func (f *vxFixture) commitment(i handoffassign.Identity, rule vrword.Word) rulesupport.SupportCommitment {
	kh := vrword.Keccak(i.RootKey)
	rel := vrword.Keccak([]byte("release"))
	c := rulesupport.SupportCommitment{Network: vxNetwork, StakingID: i.StakingID, Generation: i.Generation, RootKeyHash: kh[:], BindingRef: refOf(i), RuleID: rule[:], ReleaseDigest: rel[:]}
	msg, err := c.SignedBytes()
	require.NoError(f.t, err)
	c.Sig, err = f.signer(i.StakingID).signer.SignBytes(msg)
	require.NoError(f.t, err)
	return c
}

// freezeV5 is the companion of the view-slot certificate, with the Freeze witness built against the current VR state.
func (f *vxFixture) freezeV5(slot uint64) []byte {
	return f.freezeV5WithSupport(slot, nil, false)
}

func (f *vxFixture) freezeV5WithSupport(slot uint64, rule *vrword.Word, requireIncumbents bool) []byte {
	t := f.t
	ids := make([]string, 0, len(f.k))
	for _, i := range f.k {
		ids = append(ids, i.RootNodeID)
	}
	asm := handoffview.Assembler(handoffview.AssemblerOrder(f.intent, ids), slot)
	a := handoffview.Assembly{IntentDigest: f.intent[:], Slot: slot, Candidate: f.candRaw}
	msg, err := a.SignedBytes()
	require.NoError(t, err)
	for _, i := range f.k {
		if i.RootNodeID == asm {
			a.Sig, err = f.signer(i.StakingID).signer.SignBytes(msg)
			require.NoError(t, err)
		}
	}
	c := handoffview.ViewCertificate{Assembly: a}
	for _, i := range f.j {
		var commitments []rulesupport.SupportCommitment
		if rule != nil {
			commitments = append(commitments, f.commitment(i, *rule))
		}
		c.Readiness = append(c.Readiness, f.readiness(i, slot, commitments))
	}
	var support handoffview.RuleSupportEvidence
	if requireIncumbents {
		for _, i := range f.k {
			support.Fresh = append(support.Fresh, f.commitment(i, *rule))
		}
	}

	raw, err := handoffview.FreezeV5{Candidate: f.candRaw, Certificate: c, RuleSupport: support, Witness: f.stateRoot[:]}.Encode()
	require.NoError(t, err)
	return raw
}

// genesis is the VR-mode parent block at round 10 of epoch 1: the EVM shard installed and acknowledged at the VR state's root, the
// control state idle with the projection state and the VR root state at genesis.
func (f *vxFixture) genesis() *storage.ExecutedBlock {
	t := f.t
	si, err := storage.NewShardInfo(f.current, crypto.SHA256, f.k)
	require.NoError(t, err)
	si.Reference = rctypes.ShardReference{Round: 9, Time: 900, Epoch: 1}
	root := f.stateRoot
	si.IR = &types.InputRecord{Version: 1, RoundNumber: si.TR.Round - 1, Epoch: si.TR.Epoch, Hash: root[:], BlockHash: bytes.Clone(f.parentEV),
		PreviousHash: bytes.Repeat([]byte{0x33}, 32), SummaryValue: []byte{}, Timestamp: 900}
	si.RootHash = bytes.Clone(si.IR.Hash) // the last certified root hash is the state hash of the input record (a checkpoint requires it)
	gs := rootregistry.GenesisRootState(1, 4)
	gs.Schedule = f.schedule
	vr, err := gs.Encode()
	require.NoError(t, err)
	ctl := &handoffstate.ControlState{Network: vxNetwork, Epoch: 1, PredecessorBodyID: f.body[:], Phase: "idle", Pos: rootrecords.NewState(1, 1).Bytes(), VR: vr}
	state := storage.ShardStates{States: map[types.PartitionShardID]*storage.ShardInfo{vxShard: si}, Changed: storage.ShardSet{}, Control: ctl}
	for _, p := range f.extraShards {
		x, err := storage.NewShardInfo(p, crypto.SHA256)
		require.NoError(t, err)
		x.Reference = si.Reference
		x.IR = &types.InputRecord{Version: 1, RoundNumber: x.TR.Round - 1, Epoch: x.TR.Epoch, Hash: bytes.Repeat([]byte{0x44}, 32), BlockHash: bytes.Repeat([]byte{0x45}, 32),
			PreviousHash: bytes.Repeat([]byte{0x46}, 32), SummaryValue: []byte{}, Timestamp: 900}
		x.RootHash = bytes.Clone(x.IR.Hash)
		state.States[types.PartitionShardID{PartitionID: p.PartitionID, ShardID: p.ShardID.Key()}] = x
	}
	ut, _, err := state.UnicityTree(crypto.SHA256)
	require.NoError(t, err)
	return &storage.ExecutedBlock{BlockData: &rctypes.BlockData{Version: rctypes.VersionHandoff, Round: 10, Epoch: 1, Timestamp: 1_000,
		Payload: &rctypes.Payload{Version: rctypes.VersionHandoff}}, HashAlgo: crypto.SHA256, RootHash: ut.RootHash(), ShardState: state}
}

// block is the child of parent at round, at UC time ts, with the given handoff records and controls.
func (f *vxFixture) block(parent *storage.ExecutedBlock, round, ts uint64, records [][]byte, controls ...rctypes.PosControl) *rctypes.BlockData {
	return &rctypes.BlockData{Version: rctypes.VersionHandoff, Round: round, Epoch: 1, Timestamp: ts,
		Payload: &rctypes.Payload{Version: rctypes.VersionHandoff, HandoffRecords: records, PosControls: controls},
		Qc:      storage.CertOfBlockForTest(parent)}
}

func (f *vxFixture) exec(parent *storage.ExecutedBlock, b *rctypes.BlockData) (*storage.ExecutedBlock, error) {
	return storage.ExtendForTest(parent, b, f.orch, f.auth, f.candidates, f.svc)
}

func (f *vxFixture) must(parent *storage.ExecutedBlock, b *rctypes.BlockData) *storage.ExecutedBlock {
	f.t.Helper()
	next, err := f.exec(parent, b)
	require.NoError(f.t, err)
	if _, _, v5, v6, ok := storage.VRRetainedForTest(next); ok { // as the store does when it adds the block
		id := f.q3.Identity()
		f.candidates[string(id[:])], f.candidates["v6:"+string(id[:])] = v5, v6
	}
	return next
}

func (f *vxFixture) record(kind string, attempt, round uint64) handoffstate.OrderedHandoffRecord {
	id := f.q3.Identity()
	r := handoffstate.OrderedHandoffRecord{Network: vxNetwork, Epoch: 1, Attempt: attempt, OrderedRound: round, ActivationRound: 200, PredecessorBodyID: f.body[:],
		NextBodyID: id[:], FrozenID: make([]byte, 32), SuccessorTRHash: make([]byte, 32), Kind: kind}
	if kind == "freeze" {
		cd := sha256.Sum256(f.candRaw)
		r.FrozenID = handoffstate.D4FrozenID(id[:], f.q3.StateSummary, f.parentEV, cd[:], attempt, f.body[:])
	}
	return r
}

// final is the record that orders the whole handoff of the fixture's result at round over parent.
func (f *vxFixture) final(parent *storage.ExecutedBlock, round uint64) handoffstate.OrderedHandoffRecord {
	f.t.Helper()
	r := f.record("freeze", f.attempt, round)
	r.Kind = "commit"
	var ok bool
	r.ActivationRound, ok = storage.CommitActivationRound(f.q3.EarliestActivation, round)
	require.True(f.t, ok)
	var err error
	r.SuccessorTRHash, err = storage.AssignmentSuccessorTRHash(parent.ShardState.States[vxShard], f.candRaw, r.ActivationRound, crypto.SHA256)
	require.NoError(f.t, err)
	return r
}

// handoff is the child of parent that orders the whole handoff of the fixture's result with the given companion.
func (f *vxFixture) handoff(parent *storage.ExecutedBlock, round, ts uint64, companion []byte, controls ...rctypes.PosControl) *rctypes.BlockData {
	f.t.Helper()
	return f.block(parent, round, ts, [][]byte{f.final(parent, round).Bytes(), companion}, controls...)
}

// rootState decodes the VR root state of an executed block.
func rootState(t *testing.T, b *storage.ExecutedBlock) rootregistry.RootState {
	t.Helper()
	s, err := rootregistry.DecodeRootState(b.ShardState.Control.VR)
	require.NoError(t, err)
	return s
}

func posState(t *testing.T, b *storage.ExecutedBlock) rootrecords.State {
	t.Helper()
	s, err := rootrecords.DecodeState(b.ShardState.Control.Pos)
	require.NoError(t, err)
	return s
}

// v5Bytes is the v5 view of the fixture's candidate, as the store retains it.
func (f *vxFixture) v5Bytes() []byte {
	raw, err := rootregistry.V5Of(f.cand).Encode()
	require.NoError(f.t, err)
	return raw
}

// refOf is i's registry binding ref as a commitment field.
func refOf(i handoffassign.Identity) []byte { r := rulesupport.BindingRef(i); return r[:] }
