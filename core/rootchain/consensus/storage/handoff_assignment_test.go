package storage

import (
	"bytes"
	"crypto"
	"crypto/sha256"
	"slices"
	"sort"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/continuity"
	"github.com/unicitynetwork/bft-core/core/epoch/trust"
	assignment "github.com/unicitynetwork/bft-core/core/handoff/assignment"
	handoffstate "github.com/unicitynetwork/bft-core/core/handoff/state"
	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/core/rootchain/partitions"
	"github.com/unicitynetwork/bft-core/internal/testutils/identityfix"
	"github.com/unicitynetwork/bft-core/internal/testutils/nodeid"
	testtrustbase "github.com/unicitynetwork/bft-core/internal/testutils/trustbase"
	abcrypto "github.com/unicitynetwork/bft-go-base/crypto"
	"github.com/unicitynetwork/bft-go-base/types"
	"github.com/unicitynetwork/bft-go-base/types/hex"
)

type evmKey struct {
	id     string
	signer abcrypto.Signer
	info   *types.NodeInfo
}

func newEVMKey(t *testing.T, id string) evmKey {
	t.Helper()
	s, err := abcrypto.NewInMemorySecp256K1Signer()
	require.NoError(t, err)
	v, err := s.Verifier()
	require.NoError(t, err)
	pub, err := v.MarshalPublicKey()
	require.NoError(t, err)
	return evmKey{id: id, signer: s, info: &types.NodeInfo{NodeID: id, SigKey: pub, Stake: 1}}
}

// assignmentFixture is a four-root-node network whose single EVM shard has a
// valid installed PDR, ready for an EVM-only assignment handoff.
type assignmentFixture struct {
	// afterFreeze, when set, runs inside commitAssignment once the Freeze block is in the store and before the Commit record.
	afterFreeze func(t *testing.T)
	store       *BlockStore
	signers     map[string]abcrypto.Signer
	tb          *types.RootTrustBaseV1
	predecessor []byte
	parent      []byte
	current     *types.PartitionDescriptionRecord
	shard       types.PartitionShardID
	oldKeys     []evmKey
	nextKeys    []evmKey
	// replacementEVM is the EVM validator delegated to the replacing root entity; every other entity keeps its own.
	replacementEVM string
	// replacedRoot is the old root entity the replacing one takes the place of (the last member by default).
	replacedRoot string
	nextRootKey  evmKey // the root entity that replaces the last committee member in the successor committee
	// joined are root entities that the successor committee has in addition ("join-x", with the EVM validator "ev-x").
	joined []trust.RootMember
	// baseCommittee, when set, is the committee being replaced (a later handoff): the previous successor.
	baseCommittee []trust.RootMember
	// changes are aggregator validator replacements the candidate carries (see addAggregator).
	changes    []assignment.Change
	succ       *types.PartitionDescriptionRecord
	pop        assignment.PoPContext
	orch       *partitions.Orchestration
	base       uint64 // ordered round of the prepare record; zero means 2
	rootEpoch  uint64 // old root epoch of the handoff being built; zero means 1
	supersedes *assignment.Supersession
	current0   *types.PartitionDescriptionRecord // installed configuration the candidate replaces; nil means f.current
	// recovery, when set, makes candidate() the recovery of the committed primary: exactly K, derived, no fresh proofs.
	recovery *recoveryPlan
	// rebind keeps the root committee and only rebinds the last entity (old-d) from ev-d to replacementEVM (#1286).
	rebind bool
}

// recoveryPlan is evmassign.DeriveRecovery's output for the fixture.
type recoveryPlan struct {
	lc       assignment.Lifecycle
	root     []trust.RootMember
	bindings []trust.Binding
}

func newAssignmentFixture(t *testing.T) *assignmentFixture {
	t.Helper()
	s := profileStore(t)
	f := &assignmentFixture{store: s, parent: bytes.Repeat([]byte{5}, 32), signers: map[string]abcrypto.Signer{}}
	for _, id := range []string{nodeid.Named("old-a"), nodeid.Named("old-b"), nodeid.Named("old-c"), nodeid.Named("old-d")} {
		signer, err := abcrypto.NewInMemorySecp256K1Signer()
		require.NoError(t, err)
		f.signers[id] = signer
	}
	f.tb = testtrustbase.NewTrustBaseFromSigners(t, f.signers).(*types.RootTrustBaseV1)
	require.NoError(t, s.ConfigureHandoffAuthority(f.tb))
	var err error
	f.predecessor, err = f.tb.Hash(crypto.SHA256)
	require.NoError(t, err)

	f.oldKeys = []evmKey{newEVMKey(t, nodeid.Named("ev-a")), newEVMKey(t, nodeid.Named("ev-b")), newEVMKey(t, nodeid.Named("ev-c")), newEVMKey(t, nodeid.Named("ev-d"))}
	infos := make([]*types.NodeInfo, 0, 4)
	for _, k := range f.oldKeys {
		infos = append(infos, k.info)
	}
	f.current = &types.PartitionDescriptionRecord{Version: 1, NetworkID: 5, PartitionID: 8, PartitionTypeID: 8,
		TypeIDLen: 8, UnitIDLen: 256, T2Timeout: 5 * time.Second, Epoch: 0, EpochStart: 1,
		PartitionParams: map[string]string{"seal_registry_genesis": "g", trust.CouplingParam: "true",
			// replacing one of four equal members moves D to 1/2: the fixture states the wider (committed) policy it rotates under
			ParamContinuityMaxDist: "1/2"}, Validators: infos}
	f.installShard(t, f.current, func(si *ShardInfo) { si.IR.BlockHash = bytes.Clone(f.parent) })

	// Keep one old key and add three new ones: retained keys prove possession too.
	f.nextKeys = []evmKey{f.oldKeys[0], f.oldKeys[1], f.oldKeys[2], newEVMKey(t, nodeid.Named("ev-e"))}
	next := make([]*types.NodeInfo, 0, 4)
	for _, k := range f.nextKeys {
		next = append(next, k.info)
	}
	f.succ, err = trust.NewSuccessor(f.current, next)
	require.NoError(t, err)
	f.nextRootKey = newEVMKey(t, nodeid.Named("new-e"))
	f.replacementEVM = nodeid.Named("ev-e")
	f.pop = assignment.PoPContext{Network: 5, Attempt: 0}
	copy(f.pop.Predecessor[:], f.predecessor)
	return f
}

func (f *assignmentFixture) installShard(t *testing.T, conf *types.PartitionDescriptionRecord, tweak func(*ShardInfo)) {
	t.Helper()
	var ids []assignment.Identity
	if usesEVMOrder(conf) {
		ids, _ = f.incumbent()
	}
	si, err := NewShardInfo(conf, crypto.SHA256, ids)
	require.NoError(t, err)
	si.Reference = rctypes.ShardReference{Round: 1, Epoch: 1}
	tweak(si)
	f.shard = types.PartitionShardID{PartitionID: conf.PartitionID, ShardID: conf.ShardID.Key()}
	if f.orch == nil {
		f.store.orchestration = mockOrchestration{shardConfigs: func(uint64) (map[types.PartitionShardID]*types.PartitionDescriptionRecord, error) {
			return map[types.PartitionShardID]*types.PartitionDescriptionRecord{f.shard: conf}, nil
		}, identities: f.incumbent}
	}
	root := f.store.tree().Root()
	root.ShardState.States[f.shard] = si
	tree, _, err := root.ShardState.UnicityTree(crypto.SHA256)
	require.NoError(t, err)
	root.RootHash = tree.RootHash()
	if root.CommitQc != nil && root.CommitQc.LedgerCommitInfo != nil {
		root.CommitQc.LedgerCommitInfo.Hash = root.RootHash
	}
	require.NoError(t, f.store.storage.WriteBlock(root, true))
}

// rootMembers is the OLD committee, in candidate order.
func (f *assignmentFixture) rootMembers() []trust.RootMember {
	out := make([]trust.RootMember, 0, len(f.tb.RootNodes))
	for _, n := range f.tb.RootNodes {
		out = append(out, trust.RootMember{NodeID: n.NodeID, Key: n.SigKey, Weight: n.Stake})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].NodeID < out[j].NodeID })
	return out
}

// successorRoot is the committee after the coupled handoff: the old committee with one entity replaced (so the root and
// the EVM assignment change together, as the coupled-only rule requires).
func (f *assignmentFixture) successorRoot() []trust.RootMember {
	if f.recovery != nil {
		return append([]trust.RootMember(nil), f.recovery.root...)
	}
	out := f.rootMembers()
	if f.baseCommittee != nil {
		out = append([]trust.RootMember(nil), f.baseCommittee...)
	}
	if f.rebind {
		return out
	}
	at := len(out) - 1
	for i, m := range out {
		if m.NodeID == f.replacedRoot {
			at = i
		}
	}
	out[at] = trust.RootMember{NodeID: f.nextRootKey.id, Key: f.nextRootKey.info.SigKey, Weight: 1}
	out = append(out, f.joined...)
	sort.Slice(out, func(i, j int) bool { return out[i].NodeID < out[j].NodeID })
	return out
}

// lastLetter is the letter that a root entity and its delegated EVM validator share ("old-x", "ev-x").
func lastLetter(id string) string {
	name := nodeid.Name(id)
	return name[len(name)-1:]
}

// bindings pairs each successor root entity with a delegated EVM validator of the successor set, in order.
func (f *assignmentFixture) bindings() []trust.Binding {
	if f.recovery != nil {
		return f.recovery.bindings
	}
	root := f.successorRoot()
	out := make([]trust.Binding, len(root))
	for i, m := range root {
		// every entity keeps its delegated EVM validator ("old-x" -> "ev-x"); the replacing entity takes the new one
		out[i] = trust.Binding{RootNodeID: m.NodeID, EVMNodeID: nodeid.Named("ev-" + lastLetter(m.NodeID))}
		if m.NodeID == f.nextRootKey.id || (f.rebind && i == len(root)-1) {
			out[i].EVMNodeID = f.replacementEVM
		}
	}
	return out
}

// incumbent is the last acknowledged committee: the old root committee bound to the installed EVM validators.
func (f *assignmentFixture) incumbent() ([]assignment.Identity, [32]byte) {
	root := f.rootMembers()
	if f.baseCommittee != nil {
		root = f.baseCommittee
	}
	installed := f.current
	if f.current0 != nil {
		installed = f.current0
	}
	bindings := make([]trust.Binding, len(root))
	for i, m := range root {
		bindings[i] = trust.Binding{RootNodeID: m.NodeID, EVMNodeID: nodeid.Named("ev-" + lastLetter(m.NodeID))}
	}
	ids := identityfix.Identities(root, installed, bindings)
	d, err := assignment.IdentitiesDigest(ids)
	if err != nil {
		panic(err)
	}
	h, err := assignment.AssignmentHash(installed, d)
	if err != nil {
		panic(err)
	}
	return ids, h
}

func (f *assignmentFixture) pops(t *testing.T, ctx assignment.PoPContext, succ *types.PartitionDescriptionRecord) []assignment.PoP {
	t.Helper()
	var out []assignment.PoP
	for _, v := range succ.Validators {
		for _, k := range append(append([]evmKey(nil), f.nextKeys...), f.oldKeys...) { // the successor key first: a rotation may keep a node id
			if k.id == v.NodeID {
				p, err := assignment.SignPoP(k.signer, ctx, succ, k.id)
				require.NoError(t, err)
				out = append(out, p)
				break
			}
		}
	}
	require.Len(t, out, len(succ.Validators))
	return out
}

func (f *assignmentFixture) candidate(t *testing.T) assignment.Candidate {
	t.Helper()
	raw, err := types.Cbor.Marshal(f.succ)
	require.NoError(t, err)
	installed := f.current
	if f.current0 != nil {
		installed = f.current0
	}
	old, err := trust.PDRHash(installed)
	require.NoError(t, err)
	if f.recovery != nil {
		lc := f.recovery.lc
		return assignment.Candidate{Version: assignment.CandidateVersion, Kind: assignment.KindRecovery, Network: 5, Predecessor: bytes.Clone(f.predecessor),
			Attempt: f.pop.Attempt, RootMembers: f.successorRoot(), OldShardEpoch: installed.Epoch,
			OldActiveHash: old[:], Assignment: raw, Supersedes: f.supersedes, Bindings: f.bindings(), Identities: lc.Identities,
			Authorization: lc.Authorization, ReplacedAssignment: lc.ReplacedAssignment, Changes: f.changes}
	}
	ids := identityfix.Identities(f.successorRoot(), f.succ, f.bindings())
	f.pop.Identities, err = assignment.IdentitiesDigest(ids)
	require.NoError(t, err)
	incumbent, base := f.incumbent()
	auth := identityfix.Authorization(5, f.predecessor, base, incumbent)
	return assignment.Candidate{Version: assignment.CandidateVersion, Kind: assignment.KindPrimary, Network: 5, Predecessor: bytes.Clone(f.predecessor),
		Attempt: f.pop.Attempt, RootMembers: f.successorRoot(), OldShardEpoch: installed.Epoch,
		OldActiveHash: old[:], Assignment: raw, PoPs: f.pops(t, f.pop, f.succ), Supersedes: f.supersedes, Bindings: f.bindings(),
		Identities: ids, Authorization: auth, Changes: f.changes}
}

// rootOnly builds the legacy (version 1) root-only freeze whose successor committee is the given one: it carries no EVM
// assignment and no EVM binding.
func (f *assignmentFixture) rootOnly(t *testing.T, committee []trust.RootMember) builtFreeze {
	t.Helper()
	// a root-only body commits the operator candidate of its members (#1381 review)
	operator, err := handoffstate.D4OperatorCandidateDigest(rootOnlyMembers(committee))
	require.NoError(t, err)
	return f.rootOnlyCommitting(t, committee, operator[:])
}

func rootOnlyMembers(committee []trust.RootMember) trust.WeightSet {
	var ws trust.WeightSet
	for _, m := range committee {
		ws = append(ws, trust.Member{StakingID: m.NodeID, NodeID: m.NodeID, ConsensusKey: m.Key, Weight: 1})
	}
	return ws
}

// rootOnlyCommitting is rootOnly with the body and the companion committing the given candidate digest.
func (f *assignmentFixture) rootOnlyCommitting(t *testing.T, committee []trust.RootMember, candidate []byte) builtFreeze {
	t.Helper()
	legacy := f.build(t, f.candidate(t))
	body := legacy.body
	body.Members = rootOnlyMembers(committee)
	auth := FreezeAuthorization{Version: 1, Parent: bytes.Clone(f.parent), Candidate: bytes.Clone(candidate)}
	body.RootThreshold = trust.RootQuorumThreshold(uint64(len(body.Members)))
	body.ChangeRecordHash = handoffstate.D4CandidateContextHash(5, f.predecessor, 0, auth.Candidate, legacy.freeze.ActivationRound)
	require.NoError(t, body.Validate())
	auth.Body = body.Encode()
	id := body.Identity()
	freeze := legacy.freeze
	freeze.NextBodyID = id[:]
	freeze.FrozenID = handoffstate.D4FrozenID(id[:], body.StateSummary, f.parent, auth.Candidate, 0, f.predecessor)
	prepare := freeze
	prepare.Kind, prepare.OrderedRound, prepare.FrozenID = "prepare", 2, make([]byte, 32)
	message, err := EndorsementBytes(freeze)
	require.NoError(t, err)
	auth.Signatures = map[string]hex.Bytes{}
	for _, name := range []string{nodeid.Named("old-a"), nodeid.Named("old-b"), nodeid.Named("old-c")} {
		sig, err := f.signers[name].SignBytes(message)
		require.NoError(t, err)
		auth.Signatures[name] = sig
	}
	companion, err := auth.Bytes()
	require.NoError(t, err)
	return builtFreeze{body: body, prepare: prepare, freeze: freeze, companion: companion}
}

type builtFreeze struct {
	body      trust.TrustBaseBodyV2
	prepare   handoffstate.OrderedHandoffRecord
	freeze    handoffstate.OrderedHandoffRecord
	companion []byte
	preimage  []byte
}

// build links a candidate into the D3 body, FrozenID, record and companion,
// so a mutation of the candidate is caught only by the check that owns it.
func (f *assignmentFixture) build(t *testing.T, c assignment.Candidate, mutate ...func(*FreezeAssignmentAuthorization, *trust.TrustBaseBodyV2)) builtFreeze {
	t.Helper()
	raw, err := c.Encode()
	require.NoError(t, err)
	digest := sha256.Sum256(raw)
	rootEpoch := f.rootEpoch
	if rootEpoch == 0 {
		rootEpoch = 1
	}
	link := f.predecessor
	if rootEpoch == 1 {
		var err error
		link, err = trust.FirstV2PredecessorHash(trust.V1Anchor{Version: 1, NetworkID: 5, Epoch: 1, HashIncludingSigs: f.predecessor})
		require.NoError(t, err)
	}
	members := make(trust.WeightSet, 0, len(f.tb.RootNodes))
	for _, m := range f.successorRoot() {
		members = append(members, trust.Member{StakingID: m.NodeID, NodeID: m.NodeID, ConsensusKey: m.Key, Weight: 1})
	}
	body := trust.TrustBaseBodyV2{Version: 2, NetworkID: 5, Epoch: rootEpoch + 1, EarliestActivation: f.activation(), Members: members,
		RootThreshold:    trust.RootQuorumThreshold(uint64(len(members))),
		StateSummary:     bytes.Repeat([]byte{3}, 32),
		ChangeRecordHash: handoffstate.D4CandidateContextHash(5, f.predecessor, f.pop.Attempt, digest[:], f.activation()), PredecessorHash: link}
	auth := FreezeAssignmentAuthorization{Version: 2, Parent: bytes.Clone(f.parent), Candidate: digest[:], Preimage: raw}
	for _, m := range mutate {
		m(&auth, &body)
	}
	require.NoError(t, body.Validate())
	auth.Body = body.Encode()
	id := body.Identity()
	frozen := handoffstate.D4FrozenID(id[:], body.StateSummary, f.parent, auth.Candidate, f.pop.Attempt, f.predecessor)
	base := f.base
	if base == 0 {
		base = 2
	}
	freeze := handoffstate.OrderedHandoffRecord{Network: 5, Epoch: rootEpoch, Attempt: f.pop.Attempt, OrderedRound: base + 1, ActivationRound: f.activation(),
		PredecessorBodyID: f.predecessor, NextBodyID: id[:], FrozenID: frozen, SuccessorTRHash: make([]byte, 32), Kind: "freeze"}
	prepare := freeze
	prepare.Kind, prepare.OrderedRound, prepare.FrozenID = "prepare", base, make([]byte, 32)
	message, err := EndorsementBytes(freeze)
	require.NoError(t, err)
	auth.Signatures = map[string]hex.Bytes{}
	for _, name := range []string{nodeid.Named("old-a"), nodeid.Named("old-b"), nodeid.Named("old-c")} {
		sig, err := f.signers[name].SignBytes(message)
		require.NoError(t, err)
		auth.Signatures[name] = sig
	}
	companion, err := auth.Bytes()
	require.NoError(t, err)
	return builtFreeze{body: body, prepare: prepare, freeze: freeze, companion: companion, preimage: raw}
}

// activation is the earliest activation round of the handoff being built.
func (f *assignmentFixture) activation() uint64 {
	base := f.base
	if base == 0 {
		base = 2
	}
	return base + PrepareActivationFloorRounds
}

func (f *assignmentFixture) admit(t *testing.T, b builtFreeze) error {
	t.Helper()
	addProfileBlock(t, f.store, 2, [][]byte{b.prepare.Bytes()})
	parent, err := f.store.Block(2)
	require.NoError(t, err)
	_, err = f.store.Add(&rctypes.BlockData{Version: 3, Round: 3, Epoch: 1,
		Payload: &rctypes.Payload{Version: 3, HandoffRecords: [][]byte{b.freeze.Bytes(), b.companion}},
		Qc:      &rctypes.QuorumCert{VoteInfo: &rctypes.RoundInfo{RoundNumber: 2, Epoch: 1, CurrentRootHash: parent.RootHash}}}, nil)
	return err
}

func TestFreezeAdmitsAssignmentCandidateAndRetainsPreimage(t *testing.T) {
	f := newAssignmentFixture(t)
	b := f.build(t, f.candidate(t))
	require.NoError(t, f.admit(t, b))
	got, err := f.store.HandoffCandidate(b.freeze.NextBodyID)
	require.NoError(t, err)
	require.Equal(t, b.preimage, got)
	body, err := f.store.HandoffBody(b.freeze.NextBodyID)
	require.NoError(t, err)
	require.Equal(t, b.body.Encode(), body)
	none, err := f.store.HandoffCandidate(bytes.Repeat([]byte{1}, 32))
	require.NoError(t, err)
	require.Empty(t, none)
}

func TestFreezeAssignmentBindingIsolatedMutations(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(t *testing.T, f *assignmentFixture, c *assignment.Candidate, extra *[]func(*FreezeAssignmentAuthorization, *trust.TrustBaseBodyV2))
		want   error
		reason string
	}{
		{"missing PoP for one successor key", func(t *testing.T, f *assignmentFixture, c *assignment.Candidate, _ *[]func(*FreezeAssignmentAuthorization, *trust.TrustBaseBodyV2)) {
			c.PoPs = c.PoPs[:len(c.PoPs)-1]
		}, assignment.ErrPoP, "proofs"},
		{"PoP replayed from another attempt", func(t *testing.T, f *assignmentFixture, c *assignment.Candidate, _ *[]func(*FreezeAssignmentAuthorization, *trust.TrustBaseBodyV2)) {
			ctx := f.pop
			ctx.Attempt = 9
			c.PoPs = f.pops(t, ctx, f.succ)
		}, assignment.ErrPoP, "verification failed"},
		{"candidate names another attempt", func(t *testing.T, f *assignmentFixture, c *assignment.Candidate, _ *[]func(*FreezeAssignmentAuthorization, *trust.TrustBaseBodyV2)) {
			c.Attempt = 1
		}, handoffstate.ErrCandidateContext, "attempt"},
		{"candidate names another predecessor", func(t *testing.T, f *assignmentFixture, c *assignment.Candidate, _ *[]func(*FreezeAssignmentAuthorization, *trust.TrustBaseBodyV2)) {
			c.Predecessor = bytes.Repeat([]byte{6}, 32)
		}, handoffstate.ErrCandidateContext, "predecessor"},
		{"candidate names another network", func(t *testing.T, f *assignmentFixture, c *assignment.Candidate, _ *[]func(*FreezeAssignmentAuthorization, *trust.TrustBaseBodyV2)) {
			c.Network = 6
		}, handoffstate.ErrCandidateContext, "network"},
		{"candidate root members differ from the body", func(t *testing.T, f *assignmentFixture, c *assignment.Candidate, _ *[]func(*FreezeAssignmentAuthorization, *trust.TrustBaseBodyV2)) {
			c.RootMembers = c.RootMembers[:3]
		}, handoffstate.ErrCandidateContext, "successor root members"},
		{"a root entity without its EVM binding", func(t *testing.T, f *assignmentFixture, c *assignment.Candidate, extra *[]func(*FreezeAssignmentAuthorization, *trust.TrustBaseBodyV2)) {
			grown := append(append([]trust.RootMember(nil), c.RootMembers...), trust.RootMember{NodeID: nodeid.Named("zz-new"), Key: f.nextKeys[1].info.SigKey, Weight: 1})
			c.RootMembers = grown
			*extra = append(*extra, func(_ *FreezeAssignmentAuthorization, body *trust.TrustBaseBodyV2) {
				body.Members = append(append(trust.WeightSet(nil), body.Members...), trust.Member{StakingID: nodeid.Named("zz-new"), NodeID: nodeid.Named("zz-new"),
					ConsensusKey: f.nextKeys[1].info.SigKey, Weight: 1})
				body.RootThreshold = trust.RootQuorumThreshold(uint64(len(body.Members)))
			})
		}, trust.ErrCoupling, ""},
		{"candidate digest differs from the companion", nil, handoffstate.ErrCandidateContext, "candidate digest"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newAssignmentFixture(t)
			c := f.candidate(t)
			var extra []func(*FreezeAssignmentAuthorization, *trust.TrustBaseBodyV2)
			if tc.mutate != nil {
				tc.mutate(t, f, &c, &extra)
			} else {
				extra = append(extra, func(a *FreezeAssignmentAuthorization, body *trust.TrustBaseBodyV2) {
					a.Candidate = bytes.Repeat([]byte{8}, 32)
					body.ChangeRecordHash = handoffstate.D4CandidateContextHash(5, f.predecessor, 0, a.Candidate, body.EarliestActivation)
				})
			}
			err := f.admit(t, f.build(t, c, extra...))
			require.ErrorIs(t, err, ErrHandoffRecord)
			require.ErrorIs(t, err, tc.want)
			if tc.reason != "" {
				require.ErrorContains(t, err, tc.reason)
			}
			stored, rerr := f.store.HandoffCandidate(f.build(t, f.candidate(t)).freeze.NextBodyID)
			require.NoError(t, rerr)
			require.Empty(t, stored, "a refused candidate is never retained")
		})
	}
}

func TestFreezeAssignmentInstalledStateIsolatedMutations(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(t *testing.T, f *assignmentFixture, c *assignment.Candidate)
		want   error
		reason string
	}{
		{"stale installed epoch", func(t *testing.T, f *assignmentFixture, c *assignment.Candidate) { c.OldShardEpoch = 9 }, handoffstate.ErrCandidateContext, "installed assignment epoch"},
		{"stale installed configuration hash", func(t *testing.T, f *assignmentFixture, c *assignment.Candidate) {
			c.OldActiveHash = bytes.Repeat([]byte{1}, 32)
		}, handoffstate.ErrCandidateContext, "installed assignment hash"},
		{"fee or execution setting changed", func(t *testing.T, f *assignmentFixture, c *assignment.Candidate) {
			p := *f.succ
			p.PartitionParams = map[string]string{"seal_registry_genesis": "other"}
			raw, err := types.Cbor.Marshal(&p)
			require.NoError(t, err)
			c.Assignment = raw
			c.PoPs = f.pops(t, f.pop, &p)
		}, assignment.ErrConfig, ""},
		{"epoch skipped", func(t *testing.T, f *assignmentFixture, c *assignment.Candidate) {
			p := *f.succ
			p.Epoch = f.current.Epoch + 2
			raw, err := types.Cbor.Marshal(&p)
			require.NoError(t, err)
			c.Assignment = raw
			c.PoPs = f.pops(t, f.pop, &p)
		}, trust.ErrEpoch, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newAssignmentFixture(t)
			c := f.candidate(t)
			tc.mutate(t, f, &c)
			err := f.admit(t, f.build(t, c))
			require.ErrorIs(t, err, ErrHandoffRecord)
			require.ErrorIs(t, err, tc.want)
			if tc.reason != "" {
				require.ErrorContains(t, err, tc.reason)
			}
		})
	}
}

// The registry's member ceiling follows from the installed configuration, which every root has from the chain: no root has a setting for it (#1495).
// It is a rule of protocol revision 4, and a V2 Freeze, of an older chain, does not hold it.
func TestAV2FreezeHoldsNoMemberCeiling(t *testing.T) {
	admit := func(t *testing.T, members int, coupling string) error {
		f := newAssignmentFixture(t)
		f.current.PartitionParams[trust.CouplingParam] = coupling
		f.installShard(t, f.current, func(si *ShardInfo) { si.IR.BlockHash = bytes.Clone(f.parent) })
		var infos []*types.NodeInfo
		for i := len(f.nextKeys); i < members; i++ {
			letter := string(rune('b' + i)) // the fixture has up to the letter e
			root := newEVMKey(t, nodeid.Named("join-"+letter))
			f.joined = append(f.joined, trust.RootMember{NodeID: root.id, Key: root.info.SigKey, Weight: 1})
			f.nextKeys = append(f.nextKeys, newEVMKey(t, nodeid.Named("ev-"+letter)))
		}
		for _, k := range f.nextKeys {
			infos = append(infos, k.info)
		}
		var err error
		f.succ, err = trust.NewSuccessor(f.current, infos)
		require.NoError(t, err)
		c := f.candidate(t)
		require.Len(t, c.RootMembers, members)
		return f.admit(t, f.build(t, c))
	}
	// a V2 body is never of protocol revision 4, whose Freeze holds the ceiling (assignment.CheckMemberCeiling): an older chain keeps its rule,
	// so all three pass the ceiling and fail the next rule, as a change from four members to so many is not continuous (#1511 final review B1)
	require.ErrorIs(t, admit(t, assignment.B1MaxValidators+1, "true"), continuity.ErrMembership)
	require.ErrorIs(t, admit(t, assignment.B1MaxValidators, "true"), continuity.ErrMembership)
	require.ErrorIs(t, admit(t, assignment.B1MaxValidators+1, "false"), continuity.ErrMembership)
}

func TestPendingAssignmentAckRefusesEveryOtherHandoff(t *testing.T) {
	pending := func(si *ShardInfo) { si.TR.Epoch = si.IR.Epoch + 1 }
	t.Run("assignment without supersession", func(t *testing.T) {
		f := newAssignmentFixture(t)
		f.installShard(t, f.current, func(si *ShardInfo) { si.IR.BlockHash = bytes.Clone(f.parent); pending(si) })
		require.ErrorIs(t, f.admit(t, f.build(t, f.candidate(t))), ErrAssignmentAckPending)
	})
	t.Run("root only", func(t *testing.T) {
		f := newAssignmentFixture(t)
		f.installShard(t, f.current, func(si *ShardInfo) { si.IR.BlockHash = bytes.Clone(f.parent); pending(si) })
		err := f.admit(t, f.rootOnly(t, f.rootMembers())) // the committee is unchanged
		require.ErrorIs(t, err, ErrAssignmentAckPending)
	})
	t.Run("acknowledged assignment admits a fresh handoff", func(t *testing.T) {
		f := newAssignmentFixture(t)
		require.NoError(t, f.admit(t, f.build(t, f.candidate(t))))
	})
}

func TestFreezeCompanionCodecRefusesNonCanonicalAndWrongShape(t *testing.T) {
	f := newAssignmentFixture(t)
	b := f.build(t, f.candidate(t))
	got, err := ParseFreezeCompanion(b.companion)
	require.NoError(t, err)
	require.EqualValues(t, 2, got.Version)
	require.Equal(t, b.preimage, got.Preimage)
	for name, raw := range map[string][]byte{
		"trailing byte": append(bytes.Clone(b.companion), 0),
		"truncated":     b.companion[:len(b.companion)-1],
		"empty":         nil,
	} {
		_, err := ParseFreezeCompanion(raw)
		require.ErrorIs(t, err, ErrHandoffRecord, name)
	}
	empty, err := (FreezeAssignmentAuthorization{Version: 2, Body: []byte{1}, Parent: b.freeze.NextBodyID, Candidate: b.freeze.NextBodyID,
		Signatures: map[string]hex.Bytes{"a": {1}}}).Bytes()
	require.NoError(t, err)
	_, err = ParseFreezeCompanion(empty)
	require.ErrorIs(t, err, ErrHandoffRecord, "a version-2 companion must carry its preimage")
	wrong, err := (FreezeAssignmentAuthorization{Version: 3, Body: []byte{1}, Parent: b.freeze.NextBodyID, Candidate: b.freeze.NextBodyID,
		Preimage: []byte{1}, Signatures: map[string]hex.Bytes{"a": {1}}}).Bytes()
	require.NoError(t, err)
	_, err = ParseFreezeCompanion(wrong)
	require.ErrorIs(t, err, ErrHandoffRecord)
}

// Coupling is enforced in root block validation, on every path that can change the committee: the legacy root-only freeze
// cannot add or replace a root entity (it carries no EVM binding) on a chain that requires coupling, while an identical
// committee still passes.
func TestRootOnlyCommitteeChangeWithoutEVMBindingIsRefusedAtBlockValidation(t *testing.T) {
	t.Run("a replaced root entity is refused", func(t *testing.T) {
		f := newAssignmentFixture(t)
		err := f.admit(t, f.rootOnly(t, f.successorRoot()))
		require.ErrorIs(t, err, ErrHandoffRecord)
		require.ErrorIs(t, err, trust.ErrCoupling)
	})
	t.Run("an added root entity is refused", func(t *testing.T) {
		f := newAssignmentFixture(t)
		grown := append(f.rootMembers(), trust.RootMember{NodeID: f.nextRootKey.id, Key: f.nextRootKey.info.SigKey, Weight: 1})
		sort.Slice(grown, func(i, j int) bool { return grown[i].NodeID < grown[j].NodeID })
		err := f.admit(t, f.rootOnly(t, grown))
		require.ErrorIs(t, err, trust.ErrCoupling)
	})
	t.Run("an unchanged committee still passes", func(t *testing.T) {
		f := newAssignmentFixture(t)
		require.NoError(t, f.admit(t, f.rootOnly(t, f.rootMembers())))
	})
	t.Run("a chain that does not require coupling keeps the legacy root-only change", func(t *testing.T) {
		f := newAssignmentFixture(t)
		plain := *f.current
		plain.PartitionParams = map[string]string{"seal_registry_genesis": "g"}
		f.installShard(t, &plain, func(si *ShardInfo) { si.IR.BlockHash = bytes.Clone(f.parent) })
		require.NoError(t, f.admit(t, f.rootOnly(t, f.successorRoot())))
	})
}

// An EVM-only validator-set change is refused at block validation unless it only replaces the EVM binding of a retained root entity
// (#1286): the committee is unchanged and K's entity o4 moves from ev-d to the fresh ev-e. A swap of delegates between entities stays
// refused.
func TestEVMOnlyAssignmentChangeAtBlockValidation(t *testing.T) {
	t.Run("a binding replacement of a retained root entity is admitted", func(t *testing.T) { evmOnlyAtBlockValidation(t, false, false, nil) })
	t.Run("a swapped binding is refused", func(t *testing.T) { evmOnlyAtBlockValidation(t, false, true, assignment.ErrEVMOnly) })
	// the block path binds the candidate's members to the freeze's successor committee exactly (listed order included), so a reordered
	// list never reaches the EVM-only rule: it is refused as a context mismatch (the rule itself compares sets, see evmassign's tests)
	t.Run("the committee listed in another order", func(t *testing.T) { evmOnlyAtBlockValidation(t, true, false, handoffstate.ErrCandidateContext) })
}

func evmOnlyAtBlockValidation(t *testing.T, reordered, swapped bool, want error) {
	f := newAssignmentFixture(t)
	c := f.candidate(t)
	c.RootMembers = f.rootMembers() // the committee is unchanged; bindings must still pair the (old) committee
	root := f.rootMembers()
	if reordered {
		slices.Reverse(c.RootMembers)
		require.NotEqual(t, root, c.RootMembers)
	}
	c.Bindings = make([]trust.Binding, len(root))
	for i, m := range root {
		c.Bindings[i] = trust.Binding{RootNodeID: m.NodeID, EVMNodeID: f.succ.Validators[i].NodeID}
	}
	if swapped {
		// the first two entities exchange their kept delegates
		c.Bindings[0].EVMNodeID, c.Bindings[1].EVMNodeID = c.Bindings[1].EVMNodeID, c.Bindings[0].EVMNodeID
	}
	// the identity records and proofs follow the unchanged committee, so only the EVM-only rule can refuse
	c.Identities = identityfix.Identities(root, f.succ, c.Bindings)
	var perr error
	f.pop.Identities, perr = assignment.IdentitiesDigest(c.Identities)
	require.NoError(t, perr)
	c.PoPs = f.pops(t, f.pop, f.succ)
	err := f.admit(t, f.build(t, c, func(_ *FreezeAssignmentAuthorization, body *trust.TrustBaseBodyV2) {
		body.Members = nil
		for _, m := range root {
			body.Members = append(body.Members, trust.Member{StakingID: m.NodeID, NodeID: m.NodeID, ConsensusKey: m.Key, Weight: 1})
		}
	}))
	if want == nil {
		require.NoError(t, err)
		return
	}
	require.ErrorIs(t, err, ErrHandoffRecord)
	require.ErrorIs(t, err, want)
	if want != assignment.ErrEVMOnly {
		require.NotErrorIs(t, err, assignment.ErrEVMOnly)
	}
}

// The kind and continuity rules are judged at block admission, each refusal isolated from the acceptance control
// (TestFreezeAdmitsAssignmentCandidateAndRetainsPreimage).
func TestFreezeAdmissionJudgesTheIdentityAndContinuityRules(t *testing.T) {
	t.Run("the continuity membership budget", func(t *testing.T) {
		f := newAssignmentFixture(t)
		conf := *f.current
		conf.PartitionParams = map[string]string{"seal_registry_genesis": "g", trust.CouplingParam: "true", ParamContinuityMaxDist: "1/2", ParamContinuityMaxM: "1"}
		f.current = &conf
		f.rederive(t)
		err := f.admit(t, f.build(t, f.candidate(t)))
		require.ErrorIs(t, err, ErrHandoffRecord)
		require.ErrorIs(t, err, assignment.ErrContinuity)
		require.ErrorIs(t, err, continuity.ErrMembership)
		require.NotErrorIs(t, err, continuity.ErrTurnover)
		require.NotErrorIs(t, err, continuity.ErrWeightDistance)
	})
	t.Run("the continuity weight distance", func(t *testing.T) {
		f := newAssignmentFixture(t)
		conf := *f.current
		conf.PartitionParams = map[string]string{"seal_registry_genesis": "g", trust.CouplingParam: "true", ParamContinuityMaxDist: "1/4"}
		f.current = &conf
		f.rederive(t)
		err := f.admit(t, f.build(t, f.candidate(t)))
		require.ErrorIs(t, err, continuity.ErrWeightDistance)
		require.NotErrorIs(t, err, continuity.ErrMembership)
	})
	t.Run("K is not the acknowledged committee", func(t *testing.T) {
		f := newAssignmentFixture(t)
		forged, base := f.incumbent()
		forged = append([]assignment.Identity(nil), forged...)
		forged[0].OperatorPayee = bytes.Repeat([]byte{0xEE}, assignment.PayeeLen) // the baseline the root holds names another payee
		f.store.orchestration = mockOrchestration{shardConfigs: f.store.orchestration.(mockOrchestration).shardConfigs,
			identities: func() ([]assignment.Identity, [32]byte) { return forged, base }}
		err := f.admit(t, f.build(t, f.candidate(t)))
		require.ErrorIs(t, err, ErrHandoffRecord)
		require.ErrorIs(t, err, assignment.ErrNotIncumbent)
	})
	t.Run("a payee swapped after the proofs were signed", func(t *testing.T) {
		f := newAssignmentFixture(t)
		c := f.candidate(t)
		c.Identities = append([]assignment.Identity(nil), c.Identities...)
		c.Identities[1].OperatorPayee = bytes.Repeat([]byte{0xEE}, assignment.PayeeLen)
		err := f.admit(t, f.build(t, c))
		require.ErrorIs(t, err, ErrHandoffRecord)
		require.ErrorIs(t, err, assignment.ErrPoP)
	})
	t.Run("a recovery-kind candidate with no committed primary", func(t *testing.T) {
		f := newAssignmentFixture(t)
		c := f.candidate(t)
		c.Kind, c.PoPs, c.ReplacedAssignment = assignment.KindRecovery, nil, bytes.Repeat([]byte{1}, 32)
		err := f.admit(t, f.build(t, c))
		require.ErrorIs(t, err, ErrHandoffRecord)
		require.ErrorIs(t, err, assignment.ErrNotIncumbent, "its committee is J's, not K")
	})
}

// rederive re-installs the shard under a changed installed configuration and derives the successor from it again.
func (f *assignmentFixture) rederive(t *testing.T) {
	t.Helper()
	f.installShard(t, f.current, func(si *ShardInfo) { si.IR.BlockHash = bytes.Clone(f.parent) })
	next := make([]*types.NodeInfo, 0, len(f.nextKeys))
	for _, k := range f.nextKeys {
		next = append(next, k.info)
	}
	var err error
	f.succ, err = trust.NewSuccessor(f.current, next)
	require.NoError(t, err)
}
