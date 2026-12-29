package cmd

import (
	"bytes"
	"fmt"
	"math/big"
	"strings"

	"github.com/ethereum/go-ethereum/common"
	ethcrypto "github.com/ethereum/go-ethereum/crypto"
	vrword "github.com/unicitynetwork/bft-core/core/encoding/word"
	"github.com/unicitynetwork/bft-core/core/handoff/assignment"
	"github.com/unicitynetwork/bft-core/evm/registry/schema"
)

// The joint contract review supplies these runtime pins. An empty pin fails closed.
const (
	reviewedQualityLimitsCodeHash = "0xdad25b24dbd12f48c5551e600e816711a5c552ee67d89da03994bc6f39dd34a1"
	reviewedSelectionCoreCodeHash = "0x3bb079308ff4d5c3d7dd118a68c28b17bcc82a1346355bd19ee3cfadcf44ea62"
)

// The deployment script uses fixed CREATE senders and nonces. PosFactory
// also embeds a per-generation manifest hash, checked before normalization.
func reviewedStack(d vrDeploymentFile, alloc map[common.Address]vrAllocAccount) error {
	for _, pin := range []struct {
		role, addr, hash, expectedAddr, expectedCode string
		nonce                                        uint64
	}{
		{"views", d.Views, d.ViewsCodeHash, "0xd1efb1bda9bb8a295029ed74b2552b5892f7d6fb", "0xb67ba45029d84ade66c4aa7c3bc7ceec28a2481cac6223fa241454687658c503", 1},
		{"qualityFacet0", d.QualityFacet0, d.QualityFacet0CodeHash, "0xff0000000000000000000000000000000000000b", "0x7aa1c26ab8cfbfa7ffefc4c65ff4bf0436d25117c4328c9224a86d0a863705ca", 0},
		{"qualityFacet1", d.QualityFacet1, d.QualityFacet1CodeHash, "0xff0000000000000000000000000000000000000c", "0x50a2fc926538093db64a06fc44cf3040b41f1ca70721d4a9c4d703e159f7cb18", 1},
		{"qualityFacet2", d.QualityFacet2, d.QualityFacet2CodeHash, "0xff0000000000000000000000000000000000000d", "0x6895e977197e6d9c695ab23424741cc0082acf4542c4b6d8d51e1a4d0dc77767", 0},
		{"qualityFacet3", d.QualityFacet3, d.QualityFacet3CodeHash, "0xff0000000000000000000000000000000000000e", "0x5392775358898fdb891a9e5a90b6791d3fd1116d5634edf6a2626d2cae54659c", 0},
		{"module", d.Module, d.ModuleCodeHash, "0xff00000000000000000000000000000000000007", "0xb71347140923caa2174ef394f62d4d2873f6728f9205105486c3767469176bf0", 0},
		{"identityImpl", d.IdentityImpl, d.IdentityImplCodeHash, "0x6f80810fc87ccff980a5377ae13e3ba0bca796d0", "0x69855541fb7b8ed011dec405e6deace4f05100ced957ca0b63751c105874a833", 1},
		{"custody", d.Custody, d.CustodyCodeHash, "0xc399a50da6437b10e26aef8db67eb7f79f8f1d93", "0x3e29c939347f6d4f02715ce4a8076843fb092d830744fd641201ca365a9634ed", 2},
		{"genesisImpl", d.GenesisImpl, d.GenesisImplCodeHash, "0xcd220ea34a9d650f58317411a2be2733e4f0c46f", "0xc7c7af198a7be73d43eb940833450782faf0b37b8ea2e1b4d5d3ec2a8b35f518", 1},
		{"evidence", d.Evidence, d.EvidenceCodeHash, "0x0436ae1d18f43e988e79066835ada48804614b54", "0x312107df3d2e99ebfbb8083edf97e1a9370ff2b2970c8442e26c035c23b4fc2e", 1},
		{"selection", d.Selection, d.SelectionCodeHash, "0xd4650d6e4ee28e85749877bb7e589973a9c3a14d", "0x26982d6454c49bd5357354196ce161968a9cb5870b453455b23d4853ff82cd78", 2},
		{"reader", d.Reader, d.ReaderCodeHash, "0x42bf584fd95bf48119f9fd1626efb9ea7ae11dad", "0xb22890004d9f0b12595678fdb21269f2ff1a087407f1cd317eb29ece7595a4b0", 1},
		{"election", d.Election, d.ElectionCodeHash, "0x051a08c2e5262403690784a4ff712809d55a53c3", "0xaa1849aad77c6ada9eb7c73ad409a35906edc86434154fa860a9e178fa277657", 2},
		{"electionPublication", d.ElectionPublication, d.ElectionPublicationCodeHash, "0x08bdcce3b1c878e9162f118d47e826c782d521a3", "0x089cef58031eb3b41b46b4097bf9e5d2ac6c864d1c04fb07b199889add8f849c", 1},
		{"policy", d.Policy, d.PolicyCodeHash, "0x328e42012fbbf7c4f50fa303fbf802a90ff8db71", "0x754454ad33c6e9e82fd98ed2251c55cce48cff8e814e2a9fae5b3979e1e0d55c", 1},
		{"rewardPool", d.RewardPool, d.RewardPoolCodeHash, "0x0b53591d38dcc0367938d4b2738a9bfc27ee7b48", "0x595bd6b03ac4f99af18faa773aa98c95d8cb91fa530dbad30635e078960beb1b", 1},
		{"factory", d.Factory, d.FactoryCodeHash, "0x1e2f6dd5321bf5657c723f7b8bdf944b3d63f693", "0xabf4988326da68b8322babe11f9bb690fa2ebe6794e06bbe78294310ffd2257e", 3},
	} {
		if !d.Pos && pin.role != "views" && !strings.HasPrefix(pin.role, "qualityFacet") {
			continue
		}
		addr := common.HexToAddress(pin.expectedAddr)
		acct, ok := alloc[addr]
		raw := common.FromHex(acct.Code)
		nonce, num := bigWord(cmpOr(acct.Nonce, "0x0"))
		if !ok || !num || nonce != vrword.U64(pin.nonce) || !strings.EqualFold(pin.addr, pin.expectedAddr) || !strings.EqualFold(pin.hash, ethcrypto.Keccak256Hash(raw).Hex()) {
			return fmt.Errorf("%w: invalid %s allocation or code hash", ErrVRGenesis, pin.role)
		}
		if pin.role == "factory" {
			word, err := vrHex("manifest", d.ManifestHash, 32)
			if err != nil || bytes.Count(raw, word) != 1 {
				return fmt.Errorf("%w: factory manifest", ErrVRGenesis)
			}
			raw = bytes.Replace(raw, word, make([]byte, 32), 1)
		}
		if ethcrypto.Keccak256Hash(raw) != common.HexToHash(pin.expectedCode) {
			return fmt.Errorf("%w: unreviewed %s runtime", ErrVRGenesis, pin.role)
		}
		if (pin.role == "views" || strings.HasPrefix(pin.role, "qualityFacet") || pin.role == "selection" || pin.role == "reader" || pin.role == "electionPublication" || pin.role == "factory") && len(acct.Storage) != 0 {
			return fmt.Errorf("%w: unexpected %s storage", ErrVRGenesis, pin.role)
		}
	}
	return checkQualityChildren(d, alloc, reviewedQualityLimitsCodeHash, reviewedSelectionCoreCodeHash)
}

func checkQualityChildren(d vrDeploymentFile, alloc map[common.Address]vrAllocAccount, limitsHash, coreHash string) error {
	// The script runs the queue facet constructor at its fixed address, starting at nonce zero.
	if err := checkQualityChild(alloc, "qualityLimits", vrGenesisAddress(12), 0, d.QualityLimits, d.QualityLimitsCodeHash, limitsHash); err != nil {
		return err
	}
	if d.Pos {
		// The selection engine is itself deployed by CREATE and starts at nonce one.
		return checkQualityChild(alloc, "selectionCore", common.HexToAddress(d.Selection), 1, d.SelectionCore, d.SelectionCoreCodeHash, coreHash)
	}
	return nil
}

// The parent embeds its child's address. The deployment report also commits to the child's runtime.
func checkQualityChild(alloc map[common.Address]vrAllocAccount, role string, parent common.Address, createNonce uint64, address, hash, reviewed string) error {
	child := ethcrypto.CreateAddress(parent, createNonce)
	acct, ok := alloc[child]
	code := common.FromHex(acct.Code)
	nonce, valid := bigWord(cmpOr(acct.Nonce, "0x0"))
	if !ok || !valid || nonce != vrword.U64(1) || len(code) == 0 || len(acct.Storage) != 0 ||
		!strings.EqualFold(address, child.Hex()) || !strings.EqualFold(hash, ethcrypto.Keccak256Hash(code).Hex()) {
		return fmt.Errorf("%w: invalid %s allocation or code hash", ErrVRGenesis, role)
	}
	if !strings.EqualFold(hash, reviewed) {
		return fmt.Errorf("%w: unreviewed %s runtime", ErrVRGenesis, role)
	}
	return nil
}

// Reproduce the complete Quality.State genesis namespace from the plan,
// including the per-seat fingerprints and the independently signed offers.
func vrQualityGenesis(in vrGenesisInput, d vrDeploymentFile, ids []assignment.Identity, state vrStorage, alloc map[common.Address]vrAllocAccount) error {
	if err := reviewedStack(d, alloc); err != nil {
		return err
	}
	return vrQualityState(in, d, ids, state, alloc)
}

func vrQualityState(in vrGenesisInput, d vrDeploymentFile, ids []assignment.Identity, state vrStorage, alloc map[common.Address]vrAllocAccount) error {
	profile := in.QualityProfile
	if profile == 0 || d.QualityProfile != profile {
		return fmt.Errorf("%w: quality profile", ErrVRGenesis)
	}
	u, k := vrword.U64, vrschema.Keccak
	base := k([]byte("unicity.vr.quality.storage.v1"))
	q := func(n uint64) vrword.Word { return vrschema.SlotAdd(base, n) }
	set := func(i uint64, w vrword.Word) { state.set(q(i), w) }
	for i := uint64(0); i < 4; i++ {
		addr := vrGenesisAddress(byte(11 + i))
		set(i, vrword.AddrWord(addr))
		set(i+4, k(common.FromHex(alloc[addr].Code)))
	}
	state.set(vrschema.VRSlot(31), assignment.AcknowledgedQualityDigest(ids))
	turns := uint64(8)
	if profile == 2 {
		turns = 64
	}
	set(27, vrModuleTag(in))
	seats := packed([3]uint64{0, 1, uint64(in.Limits.NMin)}, [3]uint64{1, 1, uint64(in.Limits.NMax)})
	if in.Pos == nil {
		set(12, u(1))
		set(13, state[vrschema.VRSlot(2)])
		set(29, u(uint64(profile)))
		set(32, seats)
		set(30, u(vrPoaElectInterval))
		set(31, u(vrPoaElectInterval))
		state.set(vrschema.VRSlot(29), u(vrPoaElectInterval))
		return nil
	}
	for i, addr := range []string{d.Election, d.Custody, d.Evidence} {
		set(8+uint64(i), vrword.AddrWord(common.HexToAddress(addr)))
	}
	n := uint64(len(ids))
	set(12, packed([3]uint64{8, 8, n}))
	set(13, vrword.Word(common.HexToHash(in.Pos.AssignmentID)))
	set(14, state[vrschema.VRSlot(27)])
	set(15, state[vrschema.VRSlot(27)])
	set(26, u(1))
	policy := common.HexToAddress(d.Policy)
	digest, err := genesisPolicyDigest(in, policy)
	if err != nil {
		return err
	}
	snapshot, err := storageOf(alloc[policy])
	snapshotSlot := vrschema.MapSlot(u(1), u(0))
	floor, _, termsErr := in.Pos.retirementTerms()
	if err != nil || termsErr != nil || snapshot[vrschema.SlotAdd(snapshotSlot, 4)] != digest ||
		snapshot[vrschema.SlotAdd(snapshotSlot, 2)] != packed([3]uint64{0, 8, floor}, [3]uint64{8, 16, vrMinTopUp}) {
		return fmt.Errorf("%w: governance snapshot", ErrVRGenesis)
	}
	set(28, digest)
	set(29, packed([3]uint64{0, 1, uint64(profile)}, [3]uint64{1, 1, turns}, [3]uint64{2, 1, turns / 2}, [3]uint64{3, 1, turns / 2}, [3]uint64{4, 1, 2}, [3]uint64{5, 1, 4}, [3]uint64{6, 1, 4}))
	set(30, packed([3]uint64{0, 8, in.Pos.CadenceRounds}, [3]uint64{8, 8, in.Pos.CadenceSeconds}))
	set(31, state[vrschema.VRSlot(29)])
	stakes, err := in.Pos.stakeValues()
	if err != nil {
		return err
	}
	seats = orWord(seats, u(20<<16|1<<24))
	put128(&seats, 4, stakes.BondUnit)
	set(32, seats)
	// The fixed unit follows retryService, moved and evaluatedExclusions.
	var fixed vrword.Word
	put128(&fixed, 5, stakes.BondUnit)
	set(qualityFixedBondSlot, fixed)
	var minimum vrword.Word
	put128(&minimum, 0, stakes.MinBond)
	put128(&minimum, 16, stakes.VotingLimit)
	set(qualityMinimumSlot, minimum)
	set(qualityMaxVotesSlot, u(65536))
	// Share cap, poor/healthy service, turnover, distances and exclusion rules.
	for i, value := range []uint64{1 | 4<<16, 1 | 2<<16, 7 | 8<<16, 1 | 4<<16, 1, 1 | 2<<16, 2 | 3<<16, 2 | 8<<8 | 1<<16} {
		set(qualityRatesSlot+uint64(i), u(value))
	}
	set(qualityPlacesSlot, u(n))
	bonds, _, err := vrGenesisBonds(in)
	if err != nil {
		return err
	}
	for i, bond := range bonds {
		id := uint64(i + 1)
		key := u(id)
		position := func(slot uint64) vrword.Word { return vrschema.MapSlot(key, q(slot)) }
		principal := wordOfBig(bond)
		state.set(position(qualityPrincipalSlot), principal)
		state.set(position(qualityPlaceSlot), key)
		state.set(position(qualityBidSlot), principal)
		place := vrschema.SlotAdd(vrschema.BytesDataSlot(q(qualityPlacesSlot)), uint64(i/4))
		state.set(place, orWord(state[place], packed([3]uint64{uint64(i%4) * 8, 8, id})))
		waiting := position(qualityWaitingSlot)
		state.set(waiting, packed([3]uint64{0, 8, 1}, [3]uint64{8, 8, id}))
		ref := state[vrschema.SlotAdd(vrschema.MapSlot(key, vrschema.VRSlot(38)), 1)]
		consent := state[vrschema.StandingOfferSlot(id, 1, 1)]
		lots := k(wb(k([]byte("unicity.vr.lots.v1"))), wb(u(64)), wb(u(1)), wb(key), wb(principal))
		state.set(vrschema.SlotAdd(waiting, 2), k(wb(u(1)), wb(principal), wb(ref), wb(consent), wb(lots)))
	}
	return nil
}

const vrMinTopUp = 1_000_000_000_000_000_000

// genesisPolicyDigest mirrors GovernanceParams._snapshotHash for policy 1.
// The genesis policy commits to the actual chain ID, address and reward rate.
func genesisPolicyDigest(in vrGenesisInput, policy common.Address) (vrword.Word, error) {
	floor, _, err := in.Pos.retirementTerms()
	if err != nil {
		return vrword.Word{}, err
	}
	rate, ok := new(big.Int).SetString(in.Pos.RewardRate, 10)
	if !ok || rate.Sign() < 0 || rate.BitLen() > 128 {
		return vrword.Word{}, ErrVRGenesis
	}
	u, k := vrword.U64, vrschema.Keccak
	return k(wb(k([]byte("unicity.p85.governance.snapshot"))), wb(u(in.ChainID)), wb(vrword.AddrWord(policy)),
		wb(u(vrCustodyPolicyID)), wb(u(0)), wb(u(100)), wb(u(vrCustodyLifetimeCapBps)), wb(u(1000)), wb(u(1_000_000_000_000_000_000)),
		wb(u(1000)), wb(u(1000)), wb(u(2000)), wb(u(2000)), wb(u(vrCustodyHoldRetirement)), wb(u(floor)), wb(u(vrMinTopUp)), wb(wordOfBig(rate))), nil
}
