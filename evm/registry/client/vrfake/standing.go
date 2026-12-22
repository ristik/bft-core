package vrfake

// Standing consent (#1511 Part C, VRStandingFacet): when Standing is set the registry allocates identity ids, takes binding offers
// (ENROLL, then REPLACE or RESUME, staged) with the four service-key signatures of their standing statement, refuses register and
// proposeBinding, and custody opens a position only for an id VR admits (StakeCustody.registerStanding). PauseStanding and RemoveForPoorService end
// an offer as pauseStandingBinding and a quality removal do.

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"

	"github.com/ethereum/go-ethereum/accounts/abi"
	ethcommon "github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	ethcrypto "github.com/ethereum/go-ethereum/crypto"

	vrword "github.com/unicitynetwork/bft-core/core/encoding/word"
	vrregistration "github.com/unicitynetwork/bft-core/core/signingauthority/registration"
	"github.com/unicitynetwork/bft-core/evm/registry/client"
	"github.com/unicitynetwork/bft-core/evm/registry/schema"
)

// EnableStanding turns standing consent on for the deployment the chain's own fields name, with the given root network and genesis.
func (c *Chain) EnableStanding(rootNetwork uint64, rootGenesis vrword.Word) {
	c.Mu.Lock()
	defer c.Mu.Unlock()
	c.Standing = &vrregistration.StandingDeployment{RootNetwork: rootNetwork, RootGenesis: rootGenesis, Network: vrword.Word(c.Network),
		ChainID: vrword.U64(c.ChainID.Uint64()), Registry: c.Registry, Custody: c.Custody, Election: c.Election}
	c.StandingStates = map[uint64]*vrclient.StandingState{}
	c.StandingAllocated = map[ethcommon.Address]map[uint64]uint64{}
	c.StandingOffers = map[uint64]map[uint64]vrclient.StandingOfferView{}
}

// StandMember gives an existing (genesis) identity the standing state of a genesis seat: its ENROLL offer, version 1 at custody
// generation 1 (0 without custody), consumed and current.
func (c *Chain) StandMember(id uint64) {
	c.Mu.Lock()
	defer c.Mu.Unlock()
	gen := uint64(1)
	if c.Standing.Custody == (ethcommon.Address{}) {
		gen = 0
	}
	c.StandingStates[id] = &vrclient.StandingState{Version: 1, Nonce: 1, Current: 1, FirstEligible: 1}
	c.StandingOffers[id] = map[uint64]vrclient.StandingOfferView{1: {BindingRef: ref(c.Identities[id].Current), Digest: idTopic(id), CustodyGeneration: gen}}
	c.genesisStanding = append(c.genesisStanding, id)
}

// PauseStanding ends id's latest offer as its owner's pauseStandingBinding does.
func (c *Chain) PauseStanding(id uint64) {
	c.Mu.Lock()
	defer c.Mu.Unlock()
	c.logPause(id, c.StandingStates[id].Version)
	c.endStanding(id)
	if q := c.Pos.Quality[id]; q != nil {
		q.Applied = false
	}
}

// PauseCurrentStanding is a duty key's pauseStandingBinding of id's current offer while a newer one is staged: the newer one stays live.
func (c *Chain) PauseCurrentStanding(id uint64) {
	c.Mu.Lock()
	defer c.Mu.Unlock()
	st := c.StandingStates[id]
	if st.Current >= st.Version {
		panic("vrfake: no newer offer is staged")
	}
	st.FirstEligible = st.Current + 1
	st.Nonce++
	c.logPause(id, st.Current)
}

func (c *Chain) logPause(id, version uint64) {
	c.Logs = append(c.Logs, map[string]any{"address": c.Registry, "topics": []ethcommon.Hash{vrclient.StandingABI.Events["StandingBindingPaused"].ID, idTopic(id),
		idTopic(version)}, "data": hexutil.Bytes{}, "blockNumber": hexutil.Uint64(c.Head)})
}

// RemoveForPoorService is QualityHistoryFacet.updateQuality for an acknowledged PoorService departure of id: the consent and the application
// end, and a new application waits for both thresholds. Only the lost place among the applicants leaves a log.
func (c *Chain) RemoveForPoorService(id, eligibleProgress, eligibleTime uint64) {
	c.Mu.Lock()
	defer c.Mu.Unlock()
	if c.Pos.Quality == nil {
		c.Pos.Quality = map[uint64]*Quality{}
	}
	q := c.Pos.Quality[id]
	if q == nil {
		q = &Quality{}
		c.Pos.Quality[id] = q
	}
	q.Removals++
	q.EligibleProgress, q.EligibleTime, q.Cancelled, q.Applied = eligibleProgress, eligibleTime, true, false
	c.endStanding(id)
	c.logPlaceLost(id)
}

// Displace is a higher bid taking id's place among the applicants: its application ends, its consent does not.
func (c *Chain) Displace(id uint64) {
	c.Mu.Lock()
	defer c.Mu.Unlock()
	c.Pos.Quality[id].Applied = false
	c.logPlaceLost(id)
}

func (c *Chain) logPlaceLost(id uint64) {
	c.Logs = append(c.Logs, map[string]any{"address": c.Registry, "topics": []ethcommon.Hash{vrword.Keccak([]byte("LiveIndexChanged(uint64,bool)")), idTopic(id)},
		"data": hexutil.Bytes(make([]byte, 32)), "blockNumber": hexutil.Uint64(c.Head)})
}

// endStanding is VRShared._cancelStanding.
func (c *Chain) endStanding(id uint64) {
	if st := c.StandingStates[id]; st.FirstEligible <= st.Version {
		st.FirstEligible, st.Staged = st.Version+1, 0
		st.Nonce++
		c.Identities[id].Staged = nil
	}
}

// consentLive reports a live consent of id at its custody generation.
func (c *Chain) consentLive(id uint64) bool {
	st, p := c.StandingStates[id], c.Pos.Positions[id]
	return st != nil && p != nil && st.FirstEligible <= st.Version && c.StandingOffers[id][st.Version].CustodyGeneration == p.Generation
}

// genesisCall serves standingOffer at block 0: the first offers StandMember installed, and nothing for a later one.
func (c *Chain) genesisCall(a callArgs) (any, *rpcError) {
	m, err := vrclient.StandingABI.MethodById(a.Data[:4])
	if c.PrunedGenesis || err != nil || m.Name != "standingOffer" {
		return nil, &rpcError{Code: -32000, Message: "state at block 0 is not available"}
	}
	in, err := m.Inputs.Unpack(a.Data[4:])
	if err != nil {
		return nil, &rpcError{Code: 3, Message: "execution reverted"}
	}
	var offer vrclient.StandingOfferView
	if id := in[0].(uint64); in[1].(uint64) == 1 && slices.Contains(c.genesisStanding, id) {
		offer = c.StandingOffers[id][1]
	}
	return hexutil.Bytes(pack(vrclient.StandingABI, m.Name, offer)), nil
}

func reverted(name string) *rpcError {
	return &rpcError{Code: 3, Message: "execution reverted: " + name}
}

// storageAt serves eth_getStorageAt of the registry's standing deployment words (zero elsewhere, or with standing off).
func (c *Chain) storageAt(params []json.RawMessage) (any, *rpcError) {
	var to ethcommon.Address
	var slot ethcommon.Hash
	if len(params) < 2 || json.Unmarshal(params[0], &to) != nil || json.Unmarshal(params[1], &slot) != nil {
		return nil, &rpcError{Code: -32602, Message: "bad eth_getStorageAt params"}
	}
	if to != c.Registry || c.Standing == nil {
		return ethcommon.Hash{}, nil
	}
	d := c.Standing
	words := []vrword.Word{vrword.U64(d.RootNetwork), d.RootGenesis, d.Network, d.ChainID, vrword.AddrWord(d.Registry), vrword.AddrWord(d.Custody),
		vrword.AddrWord(d.Election)}
	for i, w := range words {
		if s := vrschema.VRSlot(vrschema.SlotStandingCustody - 5 + uint64(i)); ethcommon.Hash(s) == slot {
			return ethcommon.Hash(w), nil
		}
	}
	return ethcommon.Hash{}, nil
}

// standing serves VRStandingFacet; ok is false for a selector that is not the facet's.
func (c *Chain) standing(from ethcommon.Address, data []byte, write bool) (out []byte, rerr *rpcError, ok bool) {
	a := vrclient.StandingABI
	m, err := a.MethodById(data[:4])
	if err != nil {
		return nil, nil, false
	}
	in, err := m.Inputs.Unpack(data[4:])
	if err != nil {
		return nil, &rpcError{Code: 3, Message: "execution reverted"}, true
	}
	if c.Standing == nil {
		return nil, reverted("StandingDisabled"), true
	}
	switch m.Name {
	case "standingEnabled":
		return pack(a, m.Name, true), nil, true
	case "standingState":
		st := vrclient.StandingState{}
		if s := c.StandingStates[in[0].(uint64)]; s != nil {
			st = *s
		}
		return pack(a, m.Name, st), nil, true
	case "standingOffer":
		return pack(a, m.Name, c.StandingOffers[in[0].(uint64)][in[1].(uint64)]), nil, true
	case "allocateStandingId":
		if c.FailAllocationLookup && !write {
			return nil, &rpcError{Code: -32603, Message: "vrfake: the allocation lookup is unavailable"}, true
		}
		n := in[0].(uint64)
		if id := c.StandingAllocated[from][n]; id != 0 {
			return pack(a, m.Name, id), nil, true
		}
		if n != c.RegNonce[from] {
			return nil, revert(vrclient.VRABI, "RegistrationRefused", uint8(5)), true
		}
		id := uint64(len(c.Identities) + 1)
		if write {
			c.RegNonce[from] = n + 1
			c.Identities[id] = &Identity{Owner: from}
			c.StandingStates[id] = &vrclient.StandingState{}
			if c.StandingAllocated[from] == nil {
				c.StandingAllocated[from] = map[uint64]uint64{}
			}
			c.StandingAllocated[from][n] = id
			ev := a.Events["StandingIdAllocated"]
			c.Logs = append(c.Logs, map[string]any{"address": c.Registry, "topics": []ethcommon.Hash{ev.ID, ethcommon.BytesToHash(from.Bytes()),
				idTopic(n), idTopic(id)}, "data": hexutil.Bytes{}})
		}
		return pack(a, m.Name, id), nil, true
	case "offerStandingBinding":
		return c.offerStanding(from, in, write)
	}
	return nil, reverted("vrfake: " + m.Name + " not modelled"), true
}

func (c *Chain) offerStanding(from ethcommon.Address, in []any, write bool) ([]byte, *rpcError, bool) {
	id, generation, r := in[0].(uint64), in[1].(uint64), toReg(in[2])
	p := *abi.ConvertType(in[3], new(vrclient.StandingProofs)).(*vrclient.StandingProofs)
	idn, st := c.Identities[id], c.StandingStates[id]
	if idn == nil || st == nil || idn.Owner != from {
		return nil, revert(vrclient.VRABI, "NotOwner"), true
	}
	if (generation == 0) != (c.Standing.Custody == ethcommon.Address{}) {
		return nil, reverted("WrongCustodyGeneration"), true
	}
	if r.Nonce != st.Nonce {
		return nil, revert(vrclient.VRABI, "RegistrationRefused", uint8(5)), true
	}
	// the action as offerStandingBinding derives it
	offer, err := vrclient.NextStandingOffer(from, id, generation, *st, c.StandingOffers[id][st.Version].CustodyGeneration)
	if err != nil {
		return nil, reverted("WrongCustodyGeneration"), true
	}
	stmt := vrclient.StandingStatement{Deployment: *c.Standing, Registration: r, Offer: offer}
	if e := shape(r); e != 0 {
		return nil, revert(vrclient.VRABI, "RegistrationRefused", e), true
	}
	if stmt.Verify(p) != nil {
		return nil, revert(vrclient.VRABI, "RegistrationRefused", uint8(7)), true
	}
	if o := c.KeyOwner[ethcrypto.Keccak256Hash(r.RootKey)]; o != 0 && o != id {
		return nil, revert(vrclient.VRABI, "RegistrationRefused", uint8(6)), true
	}
	if o := c.KeyOwner[ethcrypto.Keccak256Hash(r.EvmKey)]; o != 0 && o != id {
		return nil, revert(vrclient.VRABI, "RegistrationRefused", uint8(6)), true
	}
	if !c.nodesFree(id, r) {
		return nil, revert(vrclient.VRABI, "RegistrationRefused", uint8(9)), true
	}
	if write {
		version := offer.Version
		rf := ref(r)
		if idn.Generation == 0 {
			idn.Generation, idn.Current = 1, r
			st.Current, st.FirstEligible = version, version
			c.log("Registered", []ethcommon.Hash{idTopic(id), ethcommon.BytesToHash(from.Bytes())}, rf[:])
		} else {
			staged := r
			idn.Staged = &staged
			st.Staged = version
			if offer.Action == vrregistration.StandingResume {
				st.FirstEligible = version
			}
			c.log("BindingProposed", []ethcommon.Hash{idTopic(id)}, nil)
		}
		st.Version, st.Nonce = version, r.Nonce+1
		c.KeyOwner[ethcrypto.Keccak256Hash(r.RootKey)] = id
		c.KeyOwner[ethcrypto.Keccak256Hash(r.EvmKey)] = id
		c.claimNodes(id, r)
		d := stmt.Digest()
		if c.StandingOffers[id] == nil {
			c.StandingOffers[id] = map[uint64]vrclient.StandingOfferView{}
		}
		c.StandingOffers[id][version] = vrclient.StandingOfferView{BindingRef: rf, Digest: d, CustodyGeneration: generation}
		if c.Pos != nil {
			c.refreshQuality(id)
		}
		ev := vrclient.StandingABI.Events["StandingBindingOffered"]
		c.Logs = append(c.Logs, map[string]any{"address": c.Registry, "topics": []ethcommon.Hash{ev.ID, idTopic(id), idTopic(version)}, "data": hexutil.Bytes(d[:]),
			"blockNumber": hexutil.Uint64(c.Head)})
	}
	return nil, nil, true
}

// registerStandingCustody is StakeCustody.registerStanding: VR must admit the id for this owner and root key.
func (c *Chain) registerStandingCustody(from ethcommon.Address, data []byte, write bool) ([]byte, *rpcError) {
	in, err := vrclient.CustodyStandingABI.Methods["registerStanding"].Inputs.Unpack(data[4:])
	if err != nil {
		return nil, &rpcError{Code: 3, Message: "execution reverted"}
	}
	id, rootKey, withdrawal := in[0].(uint64), in[1].([]byte), in[2].(ethcommon.Address)
	idn := c.Identities[id]
	switch {
	case c.Standing == nil || c.Pos == nil:
		return nil, reverted("StandingRegistrationRequired")
	case withdrawal == (ethcommon.Address{}):
		return nil, reverted("ZeroAddress")
	case id == 0 || c.Pos.Positions[id] != nil:
		return nil, reverted("UnknownIdentity")
	case idn == nil || idn.Owner != from || idn.Generation == 0 || !bytes.Equal(idn.Current.RootKey, rootKey):
		return nil, reverted("StandingRegistrationRequired")
	}
	if write {
		hash := ethcrypto.Keccak256Hash(rootKey)
		c.Pos.Positions[id] = &Position{Owner: from, Withdrawal: withdrawal, RootKeyHash: hash, Generation: 1}
		event := vrclient.CustodyABI.Events["Registered"]
		ev, err := event.Inputs.NonIndexed().Pack([32]byte(hash), withdrawal)
		if err != nil {
			panic(err)
		}
		c.Logs = append(c.Logs, map[string]any{"address": c.Custody,
			"topics": []ethcommon.Hash{event.ID, idTopic(id), ethcommon.BytesToHash(from.Bytes())}, "data": hexutil.Bytes(ev)})
	}
	return nil, nil
}

// Simulate runs data from `from` against `to` as eth_call does, without changing anything; a revert is the error.
func (c *Chain) Simulate(from, to ethcommon.Address, data []byte) ([]byte, error) {
	c.Mu.Lock()
	defer c.Mu.Unlock()
	out, rerr := c.exec(from, to, data, false)
	if rerr != nil {
		return nil, fmt.Errorf("%s (%v)", rerr.Message, rerr.Data)
	}
	return out, nil
}
