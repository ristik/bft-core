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

// The deployment script uses fixed CREATE senders and nonces. PosFactory
// also embeds a per-generation manifest hash, checked before normalization.
func reviewedStack(d vrDeploymentFile, alloc map[common.Address]vrAllocAccount) error {
	for _, pin := range []struct {
		role, addr, hash, expectedAddr, expectedCode string
		nonce                                        uint64
	}{
		{"views", d.Views, d.ViewsCodeHash, "0xd1efb1bda9bb8a295029ed74b2552b5892f7d6fb", "0x7e31fc841f62b3d960ec65e2bbc6e78d7352b745327e6fb7e8a07790b056c1c0", 1},
		{"qualityFacet0", d.QualityFacet0, d.QualityFacet0CodeHash, "0xff0000000000000000000000000000000000000b", "0xd242ff1fd73f26cd304bd87f8fb2d328e0b766b648ce6af320691f0011ef8b77", 0},
		{"qualityFacet1", d.QualityFacet1, d.QualityFacet1CodeHash, "0xff0000000000000000000000000000000000000c", "0xf3496b1cf2541add78c0043f3c60d1d95bcfe6e366a82d8fdefea3b6913f86c7", 0},
		{"qualityFacet2", d.QualityFacet2, d.QualityFacet2CodeHash, "0xff0000000000000000000000000000000000000d", "0xd79d9f13dea6baefd754fda06590d5678fb48828e48988a4e9578e5912787dd9", 0},
		{"qualityFacet3", d.QualityFacet3, d.QualityFacet3CodeHash, "0xff0000000000000000000000000000000000000e", "0xda2dbe3da3bdf0b19eacb96da2ac5ba98e3a4610ca937ff1e46624c8b7d18740", 0},
		{"module", d.Module, d.ModuleCodeHash, "0xff00000000000000000000000000000000000007", "0x96a49aba6700eee9fbd8d59d6d3a299caccb6bcca7e80f6f40297c75e41aa4d3", 0},
		{"identityImpl", d.IdentityImpl, d.IdentityImplCodeHash, "0x6f80810fc87ccff980a5377ae13e3ba0bca796d0", "0x45159fd7afff2b8a16a92d713397a2ff501c7d0181f39bef63ef42137f9a39f2", 1},
		{"custody", d.Custody, d.CustodyCodeHash, "0xc399a50da6437b10e26aef8db67eb7f79f8f1d93", "0xac654d6bb52249a4916f5191423ee3cb3f936fa272b880c690f4d5cf1d289d58", 2},
		{"genesisImpl", d.GenesisImpl, d.GenesisImplCodeHash, "0xcd220ea34a9d650f58317411a2be2733e4f0c46f", "0x375ba2bd3256b43b714680e3d1e6f480252e28c8b2b7f9992eb209dfd722ebc9", 1},
		{"evidence", d.Evidence, d.EvidenceCodeHash, "0x0436ae1d18f43e988e79066835ada48804614b54", "0xd55f1b1e9f4b381793b31ec9327716c8ce853377d83fa1192cdfe6e500a914e4", 1},
		{"selection", d.Selection, d.SelectionCodeHash, "0xd4650d6e4ee28e85749877bb7e589973a9c3a14d", "0xc7a1dbb1fb519e7d6d991549caf3657b3a8d6cf2f3a74c71c9569fc215332a8c", 1},
		{"reader", d.Reader, d.ReaderCodeHash, "0x42bf584fd95bf48119f9fd1626efb9ea7ae11dad", "0x2ec56d2e020b3dbac57d054c21301dd4a83951262b121bf1344a716541903bf6", 1},
		{"election", d.Election, d.ElectionCodeHash, "0x051a08c2e5262403690784a4ff712809d55a53c3", "0xabf9b09975a3c320c729d157281ed94d56e4bb9e226aeca436337fe69e2d3848", 2},
		{"electionPublication", d.ElectionPublication, d.ElectionPublicationCodeHash, "0x08bdcce3b1c878e9162f118d47e826c782d521a3", "0x32d761b2bc4eba072406ef69815728ab9b022d4e954b39706b56bb45ee63b56f", 1},
		{"policy", d.Policy, d.PolicyCodeHash, "0x328e42012fbbf7c4f50fa303fbf802a90ff8db71", "0x068b24d9cbbc9d545a105f4969460590868926c42994218d994d27168fa440f9", 1},
		{"rewardPool", d.RewardPool, d.RewardPoolCodeHash, "0x0b53591d38dcc0367938d4b2738a9bfc27ee7b48", "0x734a78be8a9dc8001c87d2147c33aa3a69052cd9739ed39c8190d98d48d661a8", 1},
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
	return nil
}

// Reproduce the complete Quality.State genesis namespace from the plan,
// including the per-seat fingerprints and the independently signed offers.
func vrQualityGenesis(in vrGenesisInput, d vrDeploymentFile, ids []assignment.Identity, state vrStorage, alloc map[common.Address]vrAllocAccount) error {
	if err := reviewedStack(d, alloc); err != nil {
		return err
	}
	profile := in.QualityProfile
	if profile == 0 {
		profile = 1
	}
	if d.QualityProfile != profile {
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
	epoch := uint64(0)
	if in.QualityProfile == 0 {
		epoch = 1
	}
	set(12, packed([3]uint64{0, 8, epoch}, [3]uint64{8, 8, n}))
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
	if err != nil || snapshot[vrschema.SlotAdd(vrschema.MapSlot(u(1), u(0)), 4)] != digest {
		return fmt.Errorf("%w: governance snapshot", ErrVRGenesis)
	}
	set(28, digest)
	set(29, packed([3]uint64{0, 1, uint64(profile)}, [3]uint64{1, 1, turns}, [3]uint64{2, 1, turns / 2}, [3]uint64{3, 1, turns / 2}, [3]uint64{4, 1, 2}, [3]uint64{5, 1, 4}, [3]uint64{6, 1, 4}))
	set(30, packed([3]uint64{0, 8, in.Pos.CadenceRounds}, [3]uint64{8, 8, in.Pos.CadenceSeconds}))
	set(31, state[vrschema.VRSlot(29)])
	unit, ok := new(big.Int).SetString(in.Pos.BondUnit, 10)
	if !ok || unit.Sign() <= 0 || unit.BitLen() > 128 {
		return ErrVRGenesis
	}
	seats = orWord(seats, u(20<<16|1<<24))
	put128(&seats, 4, unit)
	set(32, seats)
	minimum := packed([3]uint64{16, 8, 65536})
	put128(&minimum, 0, unit)
	set(33, minimum)
	// Share cap, poor/healthy service, turnover, distances and exclusion rules.
	for i, value := range []uint64{1 | 4<<16, 1 | 2<<16, 7 | 8<<16, 1 | 4<<16, 1, 1 | 2<<16, 2 | 3<<16, 2 | 8<<8 | 1<<16} {
		set(34+uint64(i), u(value))
	}
	set(50, u(n))
	bonds, _, err := vrGenesisBonds(in)
	if err != nil {
		return err
	}
	for i, bond := range bonds {
		id := uint64(i + 1)
		key := u(id)
		position := func(slot uint64) vrword.Word { return vrschema.MapSlot(key, q(slot)) }
		principal := wordOfBig(bond)
		state.set(position(43), principal)
		state.set(position(51), key)
		state.set(position(52), principal)
		place := vrschema.SlotAdd(vrschema.BytesDataSlot(q(50)), uint64(i/4))
		state.set(place, orWord(state[place], packed([3]uint64{uint64(i%4) * 8, 8, id})))
		waiting := position(42)
		state.set(waiting, packed([3]uint64{0, 8, 1}, [3]uint64{8, 8, id}))
		ref := state[vrschema.SlotAdd(vrschema.MapSlot(key, vrschema.VRSlot(38)), 1)]
		consent := state[vrschema.StandingOfferSlot(id, 1, 1)]
		lots := k(wb(k([]byte("unicity.vr.lots.v1"))), wb(u(64)), wb(u(1)), wb(key), wb(principal))
		state.set(vrschema.SlotAdd(waiting, 2), k(wb(u(1)), wb(principal), wb(ref), wb(consent), wb(lots)))
	}
	return nil
}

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
		wb(u(1000)), wb(u(1000)), wb(u(2000)), wb(u(2000)), wb(u(vrCustodyHoldRetirement)), wb(u(floor)), wb(wordOfBig(rate))), nil
}
