package cmd

import (
	"bytes"
	"errors"
	"fmt"
	"math/big"
	"strings"

	"github.com/ethereum/go-ethereum/common"
	ethcrypto "github.com/ethereum/go-ethereum/crypto"
	vrword "github.com/unicitynetwork/bft-core/core/encoding/word"
	rootregistry "github.com/unicitynetwork/bft-core/core/epoch/rules/registry"
	assignment "github.com/unicitynetwork/bft-core/core/handoff/assignment"
	"github.com/unicitynetwork/bft-core/evm/registry/projection"
	"github.com/unicitynetwork/bft-core/evm/registry/schema"
)

// The PosElectionAdapter's cached metadata (src/vr/pos/PosElectionAdapter.sol): the tag, LIABILITY_HOLDER, and the gas bounds it
// declares: the PoS-capable VR build's caps (5.0 / 1.5 / 2.5 M; VT-04b, astra's caps ruling), which VR takes as min(its ceiling, these).
var (
	vrPosTag       = vrschema.Keccak([]byte("unicity.vr.pos-p85.v1"))
	vrPosGasBounds = [8]uint64{5_000_000, 1_500_000, 2_500_000, 10_000, 10_000, 10_000, 10_000, 10_000}
)

// Measured PoS deployment limits for one lifetime lot per identity generation.
const (
	vrPosMaxCommittee = 16
	vrPosMaxPool      = 20
	vrPosLegacyPool   = 8
)

// The reviewed VRPosGenesis custody runtime (StakeCustody) and its GENESIS_IMPL and GENESIS_IMPL_CODE_HASH immutables (CustodyGenesis, the
// authenticated writer), one pair per PoS-capable VR build: a genesis takes the pair of the build its VR core is, never another build's. The
// writer's address is a CREATE address of the genesis script's fixed deployer and nonce, the same in both builds.
//
// Provenance: the code of the custody and genesisImpl accounts of a script/vr-pos-genesis.sh run (testdata/vr-genesis-pos16/README.md;
// TestPosCustodyImplementationMismatchIsRefused hashes the committed runtimes). pos16 uses the governed top-up stack.
// pos16-legacy uses unicity-pos-contracts e5d6bb77 (#111), unchanged to e54a0225. Only the
// generations made with it (testdata/vr-genesis-pos) still use it.
type vrPosCustodyPair struct{ runtime, writer common.Hash }

var (
	vrPosCustodyWriterAddress = common.HexToAddress("0xcD220EA34A9d650f58317411A2be2733e4F0c46f")
	vrPosCustodyBuilds        = map[string]vrPosCustodyPair{
		b1state.VRBuildPos16.Name: {
			runtime: common.HexToHash("0x1cf3441e537128eb9cba58df23484a0df3eaabe7c91cb52f4e99062bb5c453c2"),
			writer:  common.HexToHash("0x252b9765ddc18d0e3c85bc727929477a30e6c6bdc086b4ebf9d6e89da255733d"),
		},
		// the standing build runs the plain build's custody and writer: contracts #122 and #123 change the VR core and facets only
		// (git diff 98bd8b8 40e84b1 -- src touches src/vr alone), and the e2e verify of a plain and a standing genesis confirms it
		b1state.VRBuildPos16Standing.Name: {
			runtime: common.HexToHash("0x1cf3441e537128eb9cba58df23484a0df3eaabe7c91cb52f4e99062bb5c453c2"),
			writer:  common.HexToHash("0x252b9765ddc18d0e3c85bc727929477a30e6c6bdc086b4ebf9d6e89da255733d"),
		},
		b1state.VRBuildPos16Legacy.Name: {
			runtime: common.HexToHash("0x0009cadd857d5a7dd4ba48d0cfd493692541864ef05ee226f6157748883cb5a5"),
			writer:  common.HexToHash("0x4c1c4e7ee4f42ee13eb183bf30b5af80d7019ec37ba3c25939500ab4848e58ed"),
		},
	}
)

// vrPosCustodyBuild is the reviewed custody pair of the VR core with this runtime hash; ok is false for a core that is not a reviewed PoS build.
func vrPosCustodyBuild(registryCodeHash [32]byte) (vrPosCustodyPair, bool) {
	b, ok := b1state.VRBuildFor(registryCodeHash)
	if !ok || !b.Pos {
		return vrPosCustodyPair{}, false
	}
	pair, ok := vrPosCustodyBuilds[b.Name]
	return pair, ok
}

// custody storage appended by VT-04 (docs/p85/custody-storage-layout.txt): deploymentDomain and exposureMemberDigest.
const (
	vrCustodyDomainSlot        = 39
	vrCustodyMemberDigestSlot  = 40
	vrEvidenceReportWindowSlot = 7 // Evidence.reportWindow, after rootGenesis
)

func vrModuleTag(in vrGenesisInput) vrword.Word {
	if in.Pos != nil {
		return vrPosTag
	}
	return vrPoaTag
}

// vrPosAccounts are the accounts of the P85 stack the PoS deployment report names.
func vrPosAccounts(in vrGenesisInput, d vrDeploymentFile) (map[common.Address]string, error) {
	out := map[common.Address]string{}
	if d.Views != "" {
		out[common.HexToAddress(d.Views)] = "views"
		out[common.HexToAddress(d.QualityLimits)] = "qualityLimits"
		for i := 0; i < 4; i++ {
			out[vrGenesisAddress(byte(11+i))] = fmt.Sprintf("qualityFacet%d", i)
		}
	}
	if in.Pos == nil {
		if d.Pos {
			return nil, fmt.Errorf("%w: the deployment report is a PoS deployment but the input has no pos object", ErrVRGenesis)
		}
		return out, nil
	}
	if !d.Pos || d.PosAssignmentID == "" {
		return nil, fmt.Errorf("%w: the input is a PoS plan but the deployment report is not a PoS deployment", ErrVRGenesis)
	}
	roles := map[string]string{"factory": d.Factory, "custody": d.Custody, "genesisImpl": d.GenesisImpl, "election": d.Election,
		"evidence": d.Evidence, "selection": d.Selection, "reader": d.Reader, "policy": d.Policy, "rewardPool": d.RewardPool}
	if d.Views != "" {
		roles["identityImpl"] = d.IdentityImpl
		roles["selectionCore"] = d.SelectionCore
	}
	if d.ElectionPublication != "" || in.Limits.VMax > vrPosLegacyPool {
		roles["electionPublication"] = d.ElectionPublication
	}
	for role, s := range roles {
		a, err := vrAddress("PoS "+role, s)
		if err != nil {
			return nil, err
		}
		if a == (common.Address{}) {
			return nil, fmt.Errorf("%w: the PoS %s is the zero address", ErrVRGenesis, role)
		}
		if prior, dup := out[a]; dup {
			return nil, fmt.Errorf("%w: the PoS %s and %s are one account", ErrVRGenesis, role, prior)
		}
		if vrGenesisRole(a) != "" {
			return nil, fmt.Errorf("%w: the PoS %s collides with a VR genesis account", ErrVRGenesis, role)
		}
		out[a] = role
	}
	return out, nil
}

// vrPosExpectedState rewrites VR's expected genesis storage for the PoS module: its cached metadata (V+16..V+21), holder 0
// (V+36, V+49, the holder count in V+6). The module account itself holds no storage.
func vrPosExpectedState(in vrGenesisInput, d vrDeploymentFile, identities []assignment.Identity, vr vrStorage, moduleCode [32]byte) error {
	V := vrschema.VRSlot
	custody, err := vrAddress("PoS custody", d.Custody)
	if err != nil {
		return err
	}
	custodyHash, err := vrHex("PoS custody code hash", d.CustodyCodeHash, 32)
	if err != nil {
		return err
	}
	set := func(slot, w vrword.Word) {
		if w == (vrword.Word{}) {
			delete(vr, slot)
			return
		}
		vr[slot] = w
	}
	set(V(16), vrPosTag)
	set(V(17), packed([3]uint64{0, 4, 1}, [3]uint64{4, 8, in.Pos.CadenceRounds}, [3]uint64{12, 8, in.Pos.CadenceSeconds}))
	// Both the VR mirror and the ordinary policy start at progress 0, UC time from B1.
	set(V(27), packed([3]uint64{8, 8, in.Pos.GenesisUCTime}))
	if d.Views != "" {
		set(V(29), packed([3]uint64{0, 8, in.Pos.CadenceRounds}, [3]uint64{8, 8, in.Pos.CadenceSeconds}))
	}
	if in.QualityProfile != 0 {
		set(V(29), packed([3]uint64{0, 8, in.Pos.EmergencyRounds}, [3]uint64{8, 8, in.Pos.EmergencySeconds}))
	}
	gasBounds := vrPosGasBounds
	if d.ElectionPublication != "" {
		gasBounds[0] = 7_000_000
		if d.Views != "" {
			gasBounds[0] = b1state.VRCapsPos16.Elect
		}
	}
	for half := 0; half < 2; half++ {
		set(V(18+uint64(half)), packed([3]uint64{0, 8, gasBounds[4*half]}, [3]uint64{8, 8, gasBounds[4*half+1]},
			[3]uint64{16, 8, gasBounds[4*half+2]}, [3]uint64{24, 8, gasBounds[4*half+3]}))
	}
	cw := vrword.AddrWord(custody)
	set(V(20), cw)
	set(V(21), vrword.Word(custodyHash))
	set(V(vrschema.SlotStatus), packed([3]uint64{1, 8, in.KnownRootEpoch}, [3]uint64{21, 1, 1}))
	// holders[0] = {custody, registeredEpoch, custody code hash, module}: V+36 (a uint8 key), V+49 holderIndexPlusOne[custody] = 1
	h := vrschema.MapSlot(vrword.U64(0), V(36))
	w := packed([3]uint64{20, 8, in.KnownRootEpoch})
	addrAt(&w, 0, custody)
	set(h, w)
	set(vrschema.SlotAdd(h, 1), vrword.Word(custodyHash))
	mw := vrword.AddrWord(vrGenesisAddress(7))
	set(vrschema.SlotAdd(h, 2), mw)
	set(vrschema.MapSlot(cw, V(49)), vrword.U64(1))
	_ = moduleCode
	_ = identities
	return nil
}

// stakeValues are the plan's stake values of a governed committee.
func (p *vrInputPos) stakeValues() (assignment.StakeValues, error) {
	v := [3]*big.Int{}
	for i, text := range []string{p.BondUnit, p.MinBond, p.MaxVotingStake} {
		x, ok := new(big.Int).SetString(text, 10)
		if !ok || x.Sign() <= 0 || x.BitLen() > 128 {
			return assignment.StakeValues{}, fmt.Errorf("%w: the plan's stake value %q is not a positive decimal", ErrVRGenesis, text)
		}
		v[i] = x
	}
	return assignment.StakeValues{BondUnit: v[0], MinBond: v[1], VotingLimit: v[2]}, nil
}

// vrGenesisBonds uses the full committed principal in governed genesis,
// including any collateral above the clipped raw units. Legacy plans have
// the existing raw-weight-times-unit bond.
func vrGenesisBonds(in vrGenesisInput) ([]*big.Int, []uint64, error) {
	unit, ok := new(big.Int).SetString(in.Pos.BondUnit, 10)
	if !ok || unit.Sign() <= 0 {
		return nil, nil, ErrVRGenesis
	}
	bonds := make([]*big.Int, len(in.Identities))
	votes := make([]uint64, len(in.Identities))
	if in.QualityProfile != 0 {
		text := make([]string, len(in.Identities))
		for i, id := range in.Identities {
			text[i] = id.Principal
		}
		var err error
		bonds, err = parseGenesisPrincipals(text)
		if err != nil {
			return nil, nil, err
		}
		stakes, err := in.Pos.stakeValues()
		if err != nil {
			return nil, nil, err
		}
		raw, q, err := assignment.QualityGenesisVotes(bonds, stakes)
		if err != nil {
			return nil, nil, err
		}
		for i, id := range in.Identities {
			if id.RawWeight != raw[i] {
				return nil, nil, ErrVRGenesis
			}
		}
		return bonds, q, nil
	}
	for i, id := range in.Identities {
		bonds[i] = new(big.Int).Mul(new(big.Int).SetUint64(id.RawWeight), unit)
		votes[i] = id.RawWeight
	}
	return bonds, votes, nil
}

// vrCheckPosStack binds the P85 stack to the plan: every account allocated with the code hash the report names, custody holding exactly the
// bonds and the reward pool exactly its funding, custody's deployment domain VR, and each genesis identity's member digest in custody the
// one the roots' genesis identity carries (so a closure of the genesis assignment derives the digest custody stored).
func vrCheckPosStack(in vrGenesisInput, d vrDeploymentFile, identities []assignment.Identity, alloc map[common.Address]vrAllocAccount, posAccts map[common.Address]string) error {
	fail := func(f string, a ...any) error { return fmt.Errorf("%w: "+f, append([]any{ErrVRGenesis}, a...)...) }
	hashes := map[string]string{"custody": d.CustodyCodeHash, "election": d.ElectionCodeHash, "policy": d.PolicyCodeHash, "rewardPool": d.RewardPoolCodeHash}
	if d.ElectionPublication != "" {
		hashes["electionPublication"] = d.ElectionPublicationCodeHash
		election := common.HexToAddress(d.Election)
		impl := vrword.AddrWord(common.HexToAddress(d.ElectionPublication))
		hash, err := vrHex("publication implementation code hash", d.ElectionPublicationCodeHash, 32)
		if err != nil {
			return err
		}
		code := common.FromHex(alloc[election].Code)
		if !bytes.Contains(code, impl[:]) || !bytes.Contains(code, hash) {
			return fail("the PoS election does not pin its publication implementation and code")
		}
	}
	registryHash, _ := vrHex("registry code hash", d.RegistryCodeHash, 32)
	if (len(registryHash) == 32 && b1state.IsVRBuildPos16([32]byte(registryHash))) ||
		d.ElectionPublication != "" || in.Limits.VMax > vrPosLegacyPool || d.GenesisImplCodeHash != "" {
		core := ethcrypto.Keccak256Hash(common.FromHex(alloc[vrGenesisAddress(3)].Code))
		if err := vrCheckPosCustodyImplementation(core, d, alloc); err != nil {
			return err
		}
	}
	var custody common.Address
	for a, role := range posAccts {
		acct, ok := alloc[a]
		if !ok {
			return fail("the PoS %s %s is not allocated", role, a)
		}
		code := strings.TrimPrefix(acct.Code, "0x")
		if code == "" {
			return fail("the PoS %s has no code", role)
		}
		raw, err := vrHex("code", "0x"+code, len(code)/2)
		if err != nil {
			return err
		}
		if want, named := hashes[role]; named {
			if got := ethcrypto.Keccak256Hash(raw); !strings.EqualFold(lowerHex(got[:]), want) {
				return fail("the PoS %s code hashes to %x, the report names %s", role, got, want)
			}
		}
		if role == "custody" {
			custody = a
		}
	}
	bonds, _, err := vrGenesisBonds(in)
	if err != nil {
		return err
	}
	total := new(big.Int)
	for _, bond := range bonds {
		total.Add(total, bond)
	}
	balance := func(a common.Address) *big.Int {
		w, _ := bigWord(cmpOr(alloc[a].Balance, "0x0"))
		return new(big.Int).SetBytes(w[:])
	}
	if got := balance(custody); got.Cmp(total) != 0 {
		return fail("custody holds %s, the genesis bonds are %s", got, total)
	}
	pool, _ := vrAddress("PoS reward pool", d.RewardPool)
	funding, _ := new(big.Int).SetString(in.Pos.RewardFunding, 10)
	if got := balance(pool); got.Cmp(funding) != 0 {
		return fail("the reward pool holds %s, the plan funds %s", got, funding)
	}
	slots, err := storageOf(alloc[custody])
	if err != nil {
		return err
	}
	if got := slots[vrword.U64(vrCustodyDomainSlot)]; got != vrword.AddrWord(common.Address(vrschema.ValidatorRegistry)) {
		return fail("custody's exposure-digest domain is %x, not VR", got)
	}
	network, err := vrHex("network", in.Network, 32)
	if err != nil {
		return err
	}
	assignment, err := vrHex("assignment", in.Pos.AssignmentID, 32)
	if err != nil {
		return err
	}
	if err := vrCheckPosElection(in, d, network, alloc); err != nil {
		return err
	}
	if err := vrCheckPosCustody(in, d, network, alloc); err != nil {
		return err
	}
	if in.Pos.ReportProfile != "" {
		if err := vrCheckPosReportWindow(*in.Pos, alloc[common.HexToAddress(d.Evidence)]); err != nil {
			return err
		}
	}
	chainWord := vrword.U64(in.ChainID)
	for i, id := range identities {
		sid := uint64(i + 1)
		eid := vrschema.PoaExposureDigest(vrword.Word(network), chainWord, vrschema.ValidatorRegistry, vrword.Word(assignment), sid)
		got := slots[vrschema.MapSlot(eid, vrword.U64(vrCustodyMemberDigestSlot))]
		if in.Limits.VMax > vrPosLegacyPool {
			// vrCheckPosCustody authenticated the ordered row and its binding. The compact getter derives the genesis digest.
			got = vrschema.PoaExposureDigest(vrword.Word(network), chainWord, vrschema.ValidatorRegistry, rootregistry.GenesisResult, sid)
		}
		if !strings.EqualFold(lowerHex(got[:]), lowerHex(id.ExposureDigest)) {
			return fail("custody's member digest of genesis identity %d is %x, the roots' genesis identity carries %x", sid, got, id.ExposureDigest)
		}
	}
	return nil
}

// The custody runtime checks this immutable address and code hash before delegating. The pair is the one of the allocated VR core's build.
func vrCheckPosCustodyImplementation(core [32]byte, d vrDeploymentFile, alloc map[common.Address]vrAllocAccount) error {
	build, ok := vrPosCustodyBuild(core)
	if !ok {
		return fmt.Errorf("%w: the VR core is not a reviewed PoS build, so no custody runtime is reviewed for it", ErrVRGenesis)
	}
	if ethcrypto.Keccak256Hash(common.FromHex(alloc[common.HexToAddress(d.Custody)].Code)) != build.runtime {
		return fmt.Errorf("%w: the PoS custody runtime is not the reviewed build with an authenticated writer", ErrVRGenesis)
	}
	impl, err := vrAddress("PoS custody implementation", d.GenesisImpl)
	if err != nil {
		return err
	}
	digest, err := vrHex("PoS custody implementation code hash", d.GenesisImplCodeHash, 32)
	if err != nil {
		return err
	}
	if impl != vrPosCustodyWriterAddress || [32]byte(digest) != build.writer {
		return fmt.Errorf("%w: reported PoS custody implementation address and runtime hash do not match the reviewed pair", ErrVRGenesis)
	}
	if ethcrypto.Keccak256Hash(common.FromHex(alloc[impl].Code)) != build.writer {
		return fmt.Errorf("%w: allocated PoS custody implementation does not match its runtime hash", ErrVRGenesis)
	}
	return nil
}

// ElectionPolicy storage (the compiled layout the genesis script initializes through the factory; unicity-pos-contracts src/p85/ElectionPolicy.sol).
const (
	vrElectionInitializedSlot = 0
	vrElectionNetworkSlot     = 2
	vrElectionCustodySlot     = 3
	vrElectionRootsSlot       = 4
	vrElectionEvidenceSlot    = 5
	vrElectionSelectionSlot   = 6
	vrElectionParamsSlot      = 8  // nMin, nTarget, nMax as three 4-byte fields
	vrElectionCadenceSlot     = 9  // cadenceRounds, then cadenceSeconds, above the low 8 bytes
	vrElectionAnchorsSlot     = 10 // anchorProgress, anchorTime, attemptProgress, attemptTime
	vrElectionStagedSlot      = 18 // mapping(id => mapping(generation => Staged))
	vrElectionIndexLenSlot    = 19 // the live index: the length here, the entries (uint64, four to a word) from keccak(19)
	vrElectionPositionSlot    = 20 // mapping(id => 1-based position in the index)
	vrElectionMaxBatchSlot    = 15
	vrElectionReaderSlot      = 21
	vrElectionHookCallerSlot  = 23
	vrElectionRegistrySlot    = 24
)

// vrPosElectionExpected is the election's ENTIRE planned genesis storage, derived from the plan alone: every slot ElectionPolicy.initialize
// writes (links, limits, parameters and cadence, the live index with its reverse positions, and each genesis identity's staged binding at
// generation 1 with its key bytes and hashes). Nothing else is written at genesis, so the allocated storage must equal it slot for slot: an extra slot,
// a missing one or an altered one is refused. The manifest hash is the factory's hash of the whole manifest and is not derivable from the plan; it
// must be present and is the one word taken from the alloc.
func vrPosElectionExpected(in vrGenesisInput, d vrDeploymentFile, network []byte, manifestHash vrword.Word) (vrStorage, error) {
	e := vrStorage{}
	addr := func(name, s string) (common.Address, error) { return vrAddress("PoS "+name, s) }
	custody, err1 := addr("custody", d.Custody)
	evidence, err2 := addr("evidence", d.Evidence)
	selection, err3 := addr("selection", d.Selection)
	reader, err4 := addr("reader", d.Reader)
	policy, err5 := addr("policy", d.Policy)
	if err := errors.Join(err1, err2, err3, err4, err5); err != nil {
		return nil, err
	}
	e.set(vrword.U64(vrElectionInitializedSlot), vrword.U64(1))
	e.set(vrword.U64(1), manifestHash)
	e.set(vrword.U64(vrElectionNetworkSlot), vrword.Word(network))
	e.set(vrword.U64(vrElectionCustodySlot), vrword.AddrWord(custody))
	e.set(vrword.U64(vrElectionRootsSlot), vrword.AddrWord(common.Address(vrschema.SealRegistry)))
	e.set(vrword.U64(vrElectionEvidenceSlot), vrword.AddrWord(evidence))
	e.set(vrword.U64(vrElectionSelectionSlot), vrword.AddrWord(selection))
	// policySource (20 bytes) and vMax (uint32) share a word
	w := packed([3]uint64{20, 4, uint64(in.Limits.VMax)})
	addrAt(&w, 0, policy)
	e.set(vrword.U64(7), w)
	// ElectionParams: nMin, nTarget, nMax (uint32), maxM, distNum (uint64) in the first word; distDen, cadenceRounds, cadenceSeconds in the next
	e.set(vrword.U64(vrElectionParamsSlot), packed([3]uint64{0, 4, uint64(in.Limits.NMin)}, [3]uint64{4, 4, uint64(in.Limits.NTarget)}, [3]uint64{8, 4, uint64(in.Limits.NMax)},
		[3]uint64{12, 8, in.Continuity.MaxM}, [3]uint64{20, 8, in.Continuity.DistNum}))
	e.set(vrword.U64(vrElectionCadenceSlot), packed([3]uint64{0, 8, in.Continuity.DistDen}, [3]uint64{8, 8, in.Pos.CadenceRounds}, [3]uint64{16, 8, in.Pos.CadenceSeconds}))
	if d.Views != "" {
		clocks := packed([3]uint64{0, 8, in.Pos.CadenceRounds}, [3]uint64{8, 8, in.Pos.CadenceSeconds})
		if in.QualityProfile != 0 {
			stakes, err := in.Pos.stakeValues()
			if err != nil {
				return nil, err
			}
			put128(&clocks, 16, stakes.VotingLimit)
		}
		e.set(vrword.U64(26), clocks)
	}
	e.set(vrword.U64(vrElectionAnchorsSlot), packed([3]uint64{8, 8, in.Pos.GenesisUCTime}))
	e.set(vrword.U64(vrElectionMaxBatchSlot), vrword.U64(uint64(in.Limits.MaxBatch)))
	e.set(vrword.U64(vrElectionReaderSlot), vrword.AddrWord(reader))
	e.set(vrword.U64(vrElectionHookCallerSlot), vrword.AddrWord(vrGenesisAddress(7)))
	e.set(vrword.U64(vrElectionRegistrySlot), vrword.AddrWord(common.Address(vrschema.ValidatorRegistry)))
	// Current deployments delegate the offer index to the registry.
	// Only the pre-quality stack populated ElectionPolicy's own live index.
	if d.Views == "" {
		e.set(vrword.U64(vrElectionIndexLenSlot), vrword.U64(uint64(len(in.Identities))))
	}
	for i, id := range in.Identities {
		sid := uint64(i + 1)
		rootKey, err1 := vrHex("rootKey", id.RootKey, 33)
		evmKey, err2 := vrHex("evmKey", id.EVMKey, 33)
		payee, err3 := vrAddress("payee", id.Payee)
		if err := errors.Join(err1, err2, err3); err != nil {
			return nil, err
		}
		base := vrschema.MapSlot(vrword.U64(1), vrschema.MapSlot(vrword.U64(sid), vrword.U64(vrElectionStagedSlot)))
		rootNode, evmNode := vrschema.Keccak([]byte(id.RootNodeID)), vrschema.Keccak([]byte(id.EVMNodeID))
		e.set(base, rootNode)
		e.bytesAt(vrschema.SlotAdd(base, 1), rootKey)
		e.set(vrschema.SlotAdd(base, 2), evmNode)
		e.bytesAt(vrschema.SlotAdd(base, 3), evmKey)
		e.set(vrschema.SlotAdd(base, 4), vrword.AddrWord(payee))
		e.set(vrschema.SlotAdd(base, 5), vrschema.Keccak(wb(vrElectionBindingDomain), wb(vrword.U64(sid)), wb(vrword.U64(1)), wb(rootNode),
			wb(vrschema.Keccak(rootKey)), wb(evmNode), wb(vrschema.Keccak(evmKey)), wb(vrword.AddrWord(payee))))
		e.set(vrschema.SlotAdd(base, 7), vrschema.Keccak(rootKey))
		e.set(vrschema.SlotAdd(base, 8), vrschema.Keccak(evmKey))
		if d.Views != "" {
			continue
		}
		// the live index: entry i is identity i+1 (four uint64 to a word), and the reverse position is 1-based
		entry := vrschema.SlotAdd(vrschema.Keccak(wb(vrword.U64(vrElectionIndexLenSlot))), uint64(i)/4)
		cur := e[entry]
		cur = orWord(cur, packed([3]uint64{(uint64(i) % 4) * 8, 8, sid}))
		e.set(entry, cur)
		e.set(vrschema.MapSlot(vrword.U64(sid), vrword.U64(vrElectionPositionSlot)), vrword.U64(sid))
	}
	return e, nil
}

func orWord(a, b vrword.Word) vrword.Word {
	for i := range a {
		a[i] |= b[i]
	}
	return a
}

// vrCheckPosElection compares the election's whole allocated storage with the one the plan derives (vrPosElectionExpected): a missing link (the
// eligibility reader included), index entry or key byte, and any extra slot, is refused.
func vrCheckPosElection(in vrGenesisInput, d vrDeploymentFile, network []byte, alloc map[common.Address]vrAllocAccount) error {
	election, err := vrAddress("PoS election", d.Election)
	if err != nil {
		return err
	}
	got, err := storageOf(alloc[election])
	if err != nil {
		return err
	}
	want, err := vrPosElectionExpected(in, d, network, got[vrword.U64(1)])
	if err != nil {
		return err
	}
	if got[vrword.U64(1)] == (vrword.Word{}) {
		return fmt.Errorf("%w: the election has no manifest hash: it is not initialized", ErrVRGenesis)
	}
	if diffs := diffStorage("the PoS election", want, got); len(diffs) > 0 {
		return fmt.Errorf("%w: the election's storage is not the plan's: %s", ErrVRGenesis, strings.Join(diffs, "; "))
	}
	return nil
}

// vrElectionBindingDomain is ElectionPolicy.BINDING_DOMAIN.
var vrElectionBindingDomain = vrschema.Keccak([]byte("unicity.p85.delegation-binding"))

// wb is a word as a byte slice.
func wb(w vrword.Word) []byte { return w[:] }

// ---- custody's entire planned genesis storage ----------------------------------------------------------------------------------------------

// Fixed by the PoS genesis script (VRPosGenesis.s.sol: the policy) and by the contracts (the genesis assignment's lineage and epochs); not choices of the plan.
const (
	vrCustodyLifetimeCapBps   = 500
	vrCustodyHoldRetirement   = 2_000
	vrCustodyPolicyID         = 1
	vrCustodyCatEncumbered    = 2
	vrCustodyStatusNotEntered = 1 // the reentrancy guard's rest value
)

// retirementTerms mirrors P85ReportProfile.sol. Older plans omit the testnet profile name.
func (p vrInputPos) retirementTerms() (timeFloor, reportWindow uint64, err error) {
	switch p.ReportProfile {
	case "", "testnet":
		return 3_600, 1_800, nil
	case "production":
		return 1_296_000, 1_252_800, nil
	default:
		return 0, 0, fmt.Errorf("%w: unknown PoS retirement report profile %q", ErrVRGenesis, p.ReportProfile)
	}
}

func vrCheckPosReportWindow(p vrInputPos, evidence vrAllocAccount) error {
	_, want, err := p.retirementTerms()
	if err != nil {
		return err
	}
	slots, err := storageOf(evidence)
	if err != nil {
		return err
	}
	if slots[vrword.U64(vrEvidenceReportWindowSlot)] != vrword.U64(want) {
		return fmt.Errorf("%w: PoS evidence report window does not match the %q profile (%d UC seconds)", ErrVRGenesis, p.ReportProfile, want)
	}
	return nil
}

var (
	vrGenesisLineage       = vrschema.Keccak([]byte("p85/lane/lineage"))
	vrCustodyChainDomain   = vrschema.Keccak([]byte("unicity.p85.exposure-chain"))
	vrCustodyExpoDigestDom = vrschema.Keccak([]byte("unicity.p85.exposure-digest"))
	vrCustodyKeyDigestDom  = vrschema.Keccak([]byte("unicity.p85.key-history-digest"))
)

// vrPosCustodyExpected derives custody's whole genesis storage from the plan, replaying CustodyGenesis.initialize, one seedGenesis per identity
// and sealGenesis: the wiring, the positions, the root and EVM key claims, one lot per identity (encumbered by its genesis exposure), the
// genesis assignment and its exposures with the VR member digests, the exposure digest and key digest, and the holder facts at the liability
// namespace. Nothing else is stored at genesis, so the allocated storage must equal it slot for slot. The manifest hash is the factory's hash of the
// whole manifest and is taken from the alloc (it must be present).
func vrPosCustodyExpected(in vrGenesisInput, d vrDeploymentFile, network []byte, manifestHash vrword.Word) (vrStorage, error) {
	timeFloor, _, err := in.Pos.retirementTerms()
	if err != nil {
		return nil, err
	}
	e := vrStorage{}
	addr := func(name, s string) (common.Address, error) { return vrAddress("PoS "+name, s) }
	election, err1 := addr("election", d.Election)
	evidence, err2 := addr("evidence", d.Evidence)
	policy, err3 := addr("policy", d.Policy)
	treasury, err4 := vrAddress("PoS treasury", in.Pos.Treasury)
	assignment, err5 := vrHex("assignment", in.Pos.AssignmentID, 32)
	bondUnit, ok := new(big.Int).SetString(in.Pos.BondUnit, 10)
	if err := errors.Join(err1, err2, err3, err4, err5); err != nil {
		return nil, err
	}
	if !ok || bondUnit.Sign() <= 0 {
		return nil, fmt.Errorf("%w: the plan's bond unit is not a positive decimal", ErrVRGenesis)
	}
	vr := common.Address(vrschema.ValidatorRegistry)
	chain := vrword.U64(in.ChainID)
	net := vrword.Word(network)
	asg := vrword.Word(assignment)
	U := vrword.U64
	A := vrword.AddrWord
	e.set(U(0), U(vrCustodyStatusNotEntered))
	e.set(U(1), packed([3]uint64{0, 1, 1}, [3]uint64{1, 1, 1})) // genesisStarted, initialized
	e.set(U(2), asg)
	e.set(U(3), manifestHash)
	e.set(U(4), net)
	e.set(U(5), A(election))
	e.set(U(6), A(evidence))
	e.set(U(7), A(policy))
	e.set(U(8), A(common.Address(vrschema.SealRegistry)))
	e.set(U(9), A(treasury))
	// bondUnit low, minBond high.
	var bw vrword.Word
	put128(&bw, 0, bondUnit)
	minBond := bondUnit // of an ungoverned committee
	if in.QualityProfile != 0 {
		stakes, err := in.Pos.stakeValues()
		if err != nil {
			return nil, err
		}
		minBond = stakes.MinBond
	}
	put128(&bw, 16, minBond)
	e.set(U(10), bw)
	e.set(U(11), packed([3]uint64{0, 4, uint64(in.Limits.VMax)}, [3]uint64{4, 4, uint64(in.Limits.LMax)}, [3]uint64{8, 4, uint64(in.Limits.RMax)}, [3]uint64{12, 4, uint64(in.Limits.MaxBatch)}))
	n := uint64(len(in.Identities))
	e.set(U(12), U(n))
	e.set(U(13), U(n))
	e.set(U(14), asg)
	total := new(big.Int)
	compact := in.Limits.VMax > vrPosLegacyPool
	if compact {
		e.set(U(41), U(n))                        // _nextBinding
		e.set(vrschema.MapSlot(asg, U(44)), U(n)) // _seats[genesis]
	}
	// positions, keys, lots, exposures
	expoIDs := make([]vrword.Word, 0, n)
	expoDigest, keyDigest := vrCustodyExpoDigestDom, vrCustodyKeyDigestDom
	nsB := vrschema.LiabilityNS
	bonds, votes, err := vrGenesisBonds(in)
	if err != nil {
		return nil, err
	}
	for i, id := range in.Identities {
		sid := uint64(i + 1)
		owner, err1 := vrAddress("owner", id.Owner)
		payee, err2 := vrAddress("payee", id.Payee)
		rootKey, err3 := vrHex("rootKey", id.RootKey, 33)
		evmKey, err4 := vrHex("evmKey", id.EVMKey, 33)
		if err := errors.Join(err1, err2, err3, err4); err != nil {
			return nil, err
		}
		rootHash, evmHash := vrschema.Keccak(rootKey), vrschema.Keccak(evmKey)
		bond := bonds[i]
		if bond.BitLen() > 128 {
			return nil, fmt.Errorf("%w: identity %d's genesis bond %s does not fit a custody lot (uint128): bond unit %s x raw weight %d", ErrVRGenesis, sid, bond, bondUnit, id.RawWeight)
		}
		total.Add(total, bond)
		if d.Views != "" {
			// CustodyStorage._principal[assignment][id] freezes stake
			// independently of the raw units and capped votes.
			e.set(vrschema.MapSlot(U(sid), vrschema.MapSlot(asg, U(47))), wordOfBig(bond))
		}
		// positions[id]: owner, withdrawal (= owner), root key hash, staged (zero), then generation 1 / roleNonce 0 / openLots 1 / lotCount 1 / no retirement
		pos := vrschema.MapSlot(U(sid), U(22))
		e.set(pos, A(owner))
		e.set(vrschema.SlotAdd(pos, 1), A(owner))
		e.set(vrschema.SlotAdd(pos, 2), rootHash)
		e.set(vrschema.SlotAdd(pos, 4), packed([3]uint64{0, 8, 1}, [3]uint64{16, 4, 1}, [3]uint64{20, 4, 1}))
		// _keys[hash] = {id, role}
		e.set(vrschema.MapSlot(rootHash, U(25)), packed([3]uint64{0, 8, sid}, [3]uint64{8, 1, 1}))
		e.set(vrschema.MapSlot(evmHash, U(25)), packed([3]uint64{0, 8, sid}, [3]uint64{8, 1, 2}))
		// the lot (id = sid): moved to Encumbered by its genesis exposure
		lot := vrschema.MapSlot(U(sid), U(27))
		w0 := packed([3]uint64{0, 8, sid}, [3]uint64{8, 8, 1}) // id, generation 1; initial (uint128) above them
		put128(&w0, 16, bond)
		var w1 vrword.Word // remaining (uint128) in the low half, penalized zero
		put128(&w1, 0, bond)
		e.set(lot, w0)
		e.set(vrschema.SlotAdd(lot, 1), w1)
		e.set(vrschema.SlotAdd(lot, 2), packed([3]uint64{0, 1, vrCustodyCatEncumbered}, [3]uint64{1, 2, vrCustodyLifetimeCapBps}, [3]uint64{3, 4, 1},
			[3]uint64{7, 8, vrCustodyHoldRetirement}, [3]uint64{15, 8, timeFloor}))
		// _generationLots[id][1] = [lot]
		gl := vrschema.MapSlot(U(1), vrschema.MapSlot(U(sid), U(26)))
		e.set(gl, U(1))
		e.set(vrschema.BytesDataSlot(gl), U(sid))
		// the exposure at the genesis assignment, in the VR domain
		eid := vrschema.PoaExposureDigest(net, chain, vr, asg, sid)
		expoIDs = append(expoIDs, eid)
		if compact {
			binding := vrschema.MapSlot(U(sid), U(42))
			e.set(binding, packed([3]uint64{0, 8, sid}, [3]uint64{8, 8, 1}))
			e.set(vrschema.SlotAdd(binding, 1), vrschema.Keccak([]byte(id.RootNodeID)))
			e.set(vrschema.SlotAdd(binding, 2), rootHash)
			e.set(vrschema.SlotAdd(binding, 3), vrschema.Keccak([]byte(id.EVMNodeID)))
			e.set(vrschema.SlotAdd(binding, 4), evmHash)
			e.set(vrschema.SlotAdd(binding, 5), A(payee))
			e.set(vrschema.MapSlot(U(1), vrschema.MapSlot(U(sid), U(43))), U(sid))
			row := vrschema.SlotAdd(vrschema.BytesDataSlot(vrschema.MapSlot(asg, U(44))), uint64(i))
			e.set(row, packed([3]uint64{0, 8, sid}, [3]uint64{8, 8, sid}, [3]uint64{16, 8, votes[i]}, [3]uint64{24, 8, id.RawWeight}))
		} else {
			ex := vrschema.MapSlot(eid, U(33))
			e.set(ex, asg)
			e.set(vrschema.SlotAdd(ex, 1), packed([3]uint64{0, 8, sid}, [3]uint64{8, 8, 1}, [3]uint64{16, 8, votes[i]}, [3]uint64{24, 8, id.RawWeight}))
			e.set(vrschema.SlotAdd(ex, 2), rootHash)
			e.set(vrschema.SlotAdd(ex, 3), evmHash)
			w4 := vrword.Word{}
			addrAt(&w4, 0, payee)
			e.set(vrschema.SlotAdd(ex, 4), w4)
			e.set(vrschema.SlotAdd(ex, 5), U(1))
			e.set(vrschema.BytesDataSlot(vrschema.SlotAdd(ex, 5)), U(sid))
			e.set(vrschema.MapSlot(U(sid), vrschema.MapSlot(eid, U(34))), U(1)) // _exposureHasLot[eid][lot]
		}
		// the exposure chain of (id, 1) and the holder facts
		chainWord := vrschema.Keccak(wb(vrCustodyChainDomain), zeroWordBytes(), wb(eid))
		if !compact {
			e.set(vrschema.MapSlot(U(1), vrschema.MapSlot(U(sid), U(29))), chainWord)
			e.set(vrschema.MapSlot(U(1), vrschema.MapSlot(U(sid), U(31))), U(1))
		}
		f := vrschema.MapSlot(U(1), vrschema.MapSlot(U(sid), vrschema.SlotAdd(nsB, 1)))
		e.set(f, packed([3]uint64{1, 4, 1}, [3]uint64{5, 4, 1}))
		e.set(vrschema.SlotAdd(f, 1), chainWord)
		// the member digest of the VR domain: VR's seat digest over GENESIS_RESULT
		member := vrschema.PoaExposureDigest(net, chain, vr, rootregistry.GenesisResult, sid)
		if !compact {
			e.set(vrschema.MapSlot(eid, U(40)), member)
		}
		expoDigest = vrschema.Keccak(wb(expoDigest), wb(eid), wb(U(sid)), wb(U(votes[i])), wb(U(id.RawWeight)), wb(A(payee)), wb(member))
		keyDigest = vrschema.Keccak(wb(keyDigest), wb(U(sid)), wb(rootHash), wb(evmHash))
		_ = owner
	}
	e.set(U(18), wordOfBig(total)) // totalEncumbered: every genesis lot is encumbered
	e.set(U(39), A(vr))
	// the genesis assignment
	a := vrschema.MapSlot(asg, U(32))
	e.set(a, U(2)) // Active
	e.set(vrschema.SlotAdd(a, 1), vrGenesisLineage)
	shardEpoch := uint64(1)
	if in.QualityProfile != 0 {
		shardEpoch = 0
	}
	e.set(vrschema.SlotAdd(a, 2), packed([3]uint64{0, 8, 1}, [3]uint64{8, 8, shardEpoch}, [3]uint64{24, 8, 1}))
	e.set(vrschema.SlotAdd(a, 3), packed([3]uint64{0, 1, 1})) // offsetSet
	e.set(vrschema.SlotAdd(a, 5), expoDigest)
	e.set(vrschema.SlotAdd(a, 6), keyDigest)
	e.set(vrschema.SlotAdd(a, 7), U(vrCustodyPolicyID))
	if !compact {
		e.set(vrschema.SlotAdd(a, 8), U(uint64(len(expoIDs))))
		for i, eid := range expoIDs {
			e.set(vrschema.SlotAdd(vrschema.BytesDataSlot(vrschema.SlotAdd(a, 8)), uint64(i)), eid)
		}
	}
	return e, nil
}

func zeroWordBytes() []byte { return make([]byte, 32) }

// put128 writes a uint128 at the byte offset off of a packed word.
func put128(w *vrword.Word, off int, b *big.Int) {
	b.FillBytes(w[32-off-16 : 32-off])
}

func wordOfBig(b *big.Int) vrword.Word {
	var w vrword.Word
	b.FillBytes(w[:])
	return w
}

// vrCheckPosCustody compares custody's whole allocated storage with the one the plan derives (vrPosCustodyExpected): a cleared `initialized`, a
// member digest, a lot, the record cursor or any other slot that differs, and any extra slot, is refused.
func vrCheckPosCustody(in vrGenesisInput, d vrDeploymentFile, network []byte, alloc map[common.Address]vrAllocAccount) error {
	custody, err := vrAddress("PoS custody", d.Custody)
	if err != nil {
		return err
	}
	got, err := storageOf(alloc[custody])
	if err != nil {
		return err
	}
	if got[vrword.U64(3)] == (vrword.Word{}) {
		return fmt.Errorf("%w: custody has no manifest hash: it is not initialized", ErrVRGenesis)
	}
	want, err := vrPosCustodyExpected(in, d, network, got[vrword.U64(3)])
	if err != nil {
		return err
	}
	if diffs := diffStorage("custody", want, got); len(diffs) > 0 {
		return fmt.Errorf("%w: custody's storage is not the plan's: %s", ErrVRGenesis, strings.Join(diffs, "; "))
	}
	return nil
}
