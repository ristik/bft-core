package vrfake

import (
	"bytes"
	"math/big"

	"github.com/ethereum/go-ethereum/accounts/abi"
	ethcommon "github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	ethcrypto "github.com/ethereum/go-ethereum/crypto"
	vrword "github.com/unicitynetwork/bft-core/core/encoding/word"
	"github.com/unicitynetwork/bft-core/core/handoff/assignment"
	"github.com/unicitynetwork/bft-core/evm/assignment"
	"github.com/unicitynetwork/bft-core/evm/registry/client"
	"github.com/unicitynetwork/bft-core/evm/registry/schema"
)

// Pos models the P85 side a PoS key change reads and writes (#1286): custody's positions, Evidence's exclusions, the election's
// delegations (admitDelegation checks the generation, the role and delegation nonces, the owner's signature and the EVM key's possession
// over evmassign.DelegationDigest) and its open result with the frozen members.
type Pos struct {
	Positions    map[uint64]*Position
	Delegations  map[[2]uint64]*Delegated
	BondLots     map[[2]uint64][]*big.Int
	PositionView func(id uint64, position Position) Position
	OpenResult   [32]byte
	Frozen       []vrclient.FrozenMember
	// ParkedUntil is ElectionPolicy.parkedUntil per identity (#1303).
	ParkedUntil map[uint64]uint64
	// Admitted counts the accepted admitDelegation transactions.
	Admitted int
	// Quality is the governed registry's waiting state per identity; nil: the registry has no quality policy.
	Quality map[uint64]*Quality
	// SmallestBid, set, says that every applicant place is taken: it is the smallest stake that can be displaced, and only a larger one gets a
	// place (QualityHistoryFacet.placeOffer).
	SmallestBid *big.Int
	// Order is the custody bonds and election admissions in the order they were mined ("bond", "admit") (#1323).
	Order []string
}

// Quality is Quality.Waiting of one identity.
type Quality struct {
	Removals                       uint64
	EligibleProgress, EligibleTime uint64
	Cancelled, Applied             bool
	// Unlisted: the registry never lists the identity as an applicant, whatever was accepted.
	Unlisted bool
}

// principal is the open stake: one bond unit per lot.
func (p *Position) principal() *big.Int {
	if p.Remaining != nil {
		return p.Remaining
	}
	return new(big.Int).Mul(big.NewInt(int64(p.OpenLots)), big.NewInt(1e18))
}

// refreshQuality is refreshOffer's result for id: a complete application needs a live consent and no cancellation.
func (c *Chain) refreshQuality(id uint64) {
	if q := c.Pos.Quality[id]; q != nil {
		q.Applied = !q.Cancelled && !q.Unlisted && c.consentLive(id)
	}
}

// quality serves qualityPolicy() (the profile and the stake values only) and qualityOffer(id) of a governed registry.
func (c *Chain) quality(data []byte) ([]byte, bool) {
	if c.Pos == nil || c.Pos.Quality == nil {
		return nil, false
	}
	policy, offer := vrword.Keccak([]byte("qualityPolicy()")), vrword.Keccak([]byte("qualityOffer(uint64)"))
	economic := vrword.Keccak([]byte("policy()"))
	switch {
	case bytes.Equal(data, economic[:4]):
		words := make([]vrword.Word, 11)
		words[10] = vrword.U64(10)
		return vrword.Encode(words...), true
	case bytes.Equal(data, policy[:4]):
		words := make([]vrword.Word, vrclient.QualityPolicyWords)
		words[3] = vrword.U64(1)
		c.bondUnit().FillBytes(words[18][:])
		c.MinBond.FillBytes(words[19][:])
		c.votingLimit().FillBytes(words[20][:])
		return vrword.Encode(words...), true
	case len(data) == 36 && bytes.Equal(data[:4], offer[:4]):
		id := new(big.Int).SetBytes(data[4:]).Uint64()
		q, p := c.Pos.Quality[id], c.Pos.Positions[id]
		if q == nil {
			q = &Quality{Applied: c.consentLive(id)}
		}
		words := make([]vrword.Word, 17)
		words[0], words[1] = vrword.U64(1), vrword.U64(id)
		if p != nil {
			words[2] = vrword.U64(p.Generation)
			p.principal().FillBytes(words[3][:])
			if p.RetirementRequested {
				words[10] = vrword.U64(1)
			}
		}
		if q.Applied {
			words[7], words[8], words[9] = vrword.U64(1), vrword.U64(1), vrword.U64(1)
		}
		words[13], words[14], words[15] = vrword.U64(q.Removals), vrword.U64(q.EligibleProgress), vrword.U64(q.EligibleTime)
		return vrword.Encode(words...), true
	}
	return nil, false
}

// bondUnit and votingLimit follow the minimum bond as in the genesis: ten votes behind the minimum, and at most twenty for a member.
func (c *Chain) bondUnit() *big.Int { return new(big.Int).Quo(c.MinBond, big.NewInt(10)) }
func (c *Chain) votingLimit() *big.Int {
	return new(big.Int).Mul(c.bondUnit(), big.NewInt(assignment.MaxSeatVotes))
}

// Position is custody's position of one identity; the owner is the VR identity's unless Owner is set.
type Position struct {
	Remaining           *big.Int
	Owner               ethcommon.Address
	Withdrawal          ethcommon.Address
	RootKeyHash         [32]byte
	Generation          uint64
	RoleNonce           uint64
	OpenLots            uint32
	LotCount            uint32
	RetirementRequested bool
	Excluded            bool
}

// Delegated is the election's staged binding of (id, generation) and its next delegation nonce.
type Delegated struct {
	Binding   vrclient.Delegation
	NextNonce uint64
}

// NewPos is an empty P85 model.
func NewPos() *Pos {
	return &Pos{Positions: map[uint64]*Position{}, Delegations: map[[2]uint64]*Delegated{}, BondLots: map[[2]uint64][]*big.Int{}}
}

func (c *Chain) position(id uint64) []byte {
	p := c.Pos.Positions[id]
	idn := c.Identities[id]
	if p == nil || idn == nil {
		return pack(vrclient.CustodyABI, "positions", ethcommon.Address{}, ethcommon.Address{}, [32]byte{}, [32]byte{}, uint64(0), uint64(0), uint32(0), uint32(0), false)
	}
	if c.Pos.PositionView != nil {
		view := c.Pos.PositionView(id, *p)
		p = &view
	}
	owner := idn.Owner
	if p.Owner != (ethcommon.Address{}) {
		owner = p.Owner
	}
	withdrawal := p.Withdrawal
	if withdrawal == (ethcommon.Address{}) {
		withdrawal = owner
	}
	lotCount := max(p.LotCount, p.OpenLots) // older fixtures only set OpenLots
	return pack(vrclient.CustodyABI, "positions", owner, withdrawal, p.RootKeyHash, [32]byte{}, p.Generation, p.RoleNonce, p.OpenLots, lotCount,
		p.RetirementRequested)
}

func (c *Chain) evidence(data []byte) ([]byte, *rpcError) {
	a := vrclient.EvidenceABI
	m, err := a.MethodById(data[:4])
	if err != nil {
		return nil, &rpcError{Code: 3, Message: "execution reverted"}
	}
	in, err := m.Inputs.Unpack(data[4:])
	if err != nil {
		return nil, &rpcError{Code: 3, Message: "execution reverted"}
	}
	p := c.Pos.Positions[in[0].(uint64)]
	return pack(a, "excluded", p != nil && p.Excluded), nil
}

func (c *Chain) election(from ethcommon.Address, data []byte, write bool) ([]byte, *rpcError) {
	if m, err := vrclient.PosPublishABI.MethodById(data[:4]); err == nil {
		in, err := m.Inputs.Unpack(data[4:])
		if err != nil {
			return nil, &rpcError{Code: 3, Message: "execution reverted"}
		}
		switch m.Name {
		case "openResult":
			return pack(vrclient.PosPublishABI, "openResult", c.Pos.OpenResult), nil
		case "parkedUntil":
			return pack(vrclient.PosPublishABI, "parkedUntil", c.Pos.ParkedUntil[in[0].(uint64)]), nil
		case "frozenMembers":
			if in[0].([32]byte) != c.Pos.OpenResult {
				return pack(vrclient.PosPublishABI, "frozenMembers", []vrclient.FrozenMember{}), nil
			}
			return pack(vrclient.PosPublishABI, "frozenMembers", c.Pos.Frozen), nil
		}
		return nil, &rpcError{Code: 3, Message: "execution reverted (vrfake: " + m.Name + " not modelled)"}
	}
	a := vrclient.PosElectionABI
	m, err := a.MethodById(data[:4])
	if err != nil {
		return nil, &rpcError{Code: 3, Message: "execution reverted"}
	}
	in, err := m.Inputs.Unpack(data[4:])
	if err != nil {
		return nil, &rpcError{Code: 3, Message: "execution reverted"}
	}
	switch m.Name {
	case "delegation":
		delegations := c.Pos.Delegations
		if c.atFinalized {
			delegations = c.FinalizedDelegations
		}
		d := delegations[[2]uint64{in[0].(uint64), in[1].(uint64)}]
		if d == nil {
			d = &Delegated{Binding: vrclient.Delegation{RootKey: []byte{}, EvmKey: []byte{}}}
		}
		var h [32]byte
		if d.Binding.OperatorPayee != (ethcommon.Address{}) {
			h = c.bindingHash(in[0].(uint64), in[1].(uint64), d.Binding)
		}
		return pack(a, "delegation", d.Binding, h, d.NextNonce), nil
	case "delegationDigest":
		var r vrclient.DelegationRequest
		convert(in[0], &r)
		d := c.delegationDigest(r)
		return pack(a, "delegationDigest", d), nil
	case "admitDelegation":
		var r vrclient.DelegationRequest
		convert(in[0], &r)
		idn, p := c.Identities[r.Id], c.Pos.Positions[r.Id]
		if idn == nil || p == nil {
			return nil, &rpcError{Code: 3, Message: "execution reverted: UnknownIdentity"}
		}
		if r.Generation != p.Generation {
			return nil, &rpcError{Code: 3, Message: "execution reverted: StaleGeneration"}
		}
		if r.RoleNonce != p.RoleNonce {
			return nil, &rpcError{Code: 3, Message: "execution reverted: RoleNonceMismatch"}
		}
		key := [2]uint64{r.Id, r.Generation}
		cur := c.Pos.Delegations[key]
		next := uint64(0)
		if cur != nil {
			next = cur.NextNonce
		}
		if r.DelegationNonce != next {
			return nil, &rpcError{Code: 3, Message: "execution reverted: DelegationNonceMismatch"}
		}
		if [32]byte(ethcrypto.Keccak256(r.Binding.RootKey)) != p.RootKeyHash {
			return nil, &rpcError{Code: 3, Message: "execution reverted: WrongRootKey"}
		}
		d := c.delegationDigest(r)
		owner, ok := recoverAddr(d, in[1].([]byte))
		if !ok || (owner != idn.Owner && owner != p.Owner) {
			return nil, &rpcError{Code: 3, Message: "execution reverted: BadOwnerAuthorization"}
		}
		if !verifyPoP(r.Binding.EvmKey, d, in[2].([]byte)) {
			return nil, &rpcError{Code: 3, Message: "execution reverted: BadEvmPossession"}
		}
		if q := c.Pos.Quality[r.Id]; q != nil && q.Cancelled && (c.Progress < q.EligibleProgress || c.UcTime < q.EligibleTime) {
			return nil, &rpcError{Code: 3, Message: "execution reverted"} // refreshOffer's require has no reason
		}
		if q := c.Pos.Quality[r.Id]; q != nil && !q.Applied && c.Pos.SmallestBid != nil && p.principal().Cmp(c.Pos.SmallestBid) <= 0 {
			return nil, &rpcError{Code: 3, Message: "execution reverted: IndexFull"}
		}
		if write {
			if q := c.Pos.Quality[r.Id]; q != nil {
				q.Cancelled = false
				c.refreshQuality(r.Id)
			}
			c.Pos.Delegations[key] = &Delegated{Binding: r.Binding, NextNonce: next + 1}
			c.Pos.Admitted++
			c.Pos.Order = append(c.Pos.Order, "admit")
		}
		return nil, nil
	}
	return nil, &rpcError{Code: 3, Message: "execution reverted (vrfake: " + m.Name + " not modelled)"}
}

func (c *Chain) delegationDigest(r vrclient.DelegationRequest) [32]byte {
	var chain [32]byte
	c.ChainID.FillBytes(chain[:])
	return evmassign.DelegationDigest(c.Network, chain, c.Election, evmassign.DelegationRequest{Id: r.Id, Generation: r.Generation, RoleNonce: r.RoleNonce,
		DelegationNonce: r.DelegationNonce, Expiry: r.Expiry, Binding: evmassign.DelegationBinding{RootNodeID: r.Binding.RootNodeID, RootKey: r.Binding.RootKey,
			EvmNodeID: r.Binding.EvmNodeID, EvmKey: r.Binding.EvmKey, OperatorPayee: r.Binding.OperatorPayee}})
}

// bindingHash is ElectionPolicy's binding hash of (id, generation, binding).
func (c *Chain) bindingHash(id, generation uint64, d vrclient.Delegation) [32]byte {
	return BindingHash(id, generation, d)
}

// BindingHash is ElectionPolicy's binding hash of (id, generation, binding): what a frozen member records.
func BindingHash(id, generation uint64, d vrclient.Delegation) [32]byte {
	wid, wgen := vrword.U64(id), vrword.U64(generation)
	dom := vrschema.Keccak([]byte("unicity.p85.delegation-binding"))
	return [32]byte(ethcrypto.Keccak256(dom[:], wid[:], wgen[:], d.RootNodeID[:], ethcrypto.Keccak256(d.RootKey), d.EvmNodeID[:],
		ethcrypto.Keccak256(d.EvmKey), ethcommon.LeftPadBytes(d.OperatorPayee[:], 32)))
}

func convert(v any, out any) { abi.ConvertType(v, out) }

// recoverAddr is the signer address of a contracts-form (v 27/28) signature over digest.
func recoverAddr(digest [32]byte, sig []byte) (ethcommon.Address, bool) {
	if len(sig) != 65 || (sig[64] != 27 && sig[64] != 28) {
		return ethcommon.Address{}, false
	}
	rec := bytes.Clone(sig)
	rec[64] -= 27
	pub, err := ethcrypto.SigToPub(digest[:], rec)
	if err != nil {
		return ethcommon.Address{}, false
	}
	return ethcrypto.PubkeyToAddress(*pub), true
}

// registerCustody models the first registration of an identity already registered in VR.
func (c *Chain) registerCustody(from ethcommon.Address, in []any, write bool) ([]byte, *rpcError) {
	a := vrclient.CustodyABI
	rootKey, withdrawal := in[0].([]byte), in[2].(ethcommon.Address)
	hash := ethcrypto.Keccak256Hash(rootKey)
	id := c.KeyOwner[hash]
	identity := c.Identities[id]
	if identity == nil || identity.Owner != from || c.Pos.Positions[id] != nil ||
		!bytes.Equal(identity.Current.RootKey, rootKey) || withdrawal == (ethcommon.Address{}) {
		return nil, &rpcError{Code: 3, Message: "execution reverted: custody registration refused"}
	}
	digest, err := vrclient.CustodyRegisterDigest(c.Network, c.ChainID, c.Custody, from, withdrawal, rootKey, 0)
	if err != nil || !verifyPoP(rootKey, digest, in[1].([]byte)) {
		return nil, &rpcError{Code: 3, Message: "execution reverted: custody root possession refused"}
	}
	if write {
		c.Pos.Positions[id] = &Position{Owner: from, Withdrawal: withdrawal, RootKeyHash: hash, Generation: 1}
		event := a.Events["Registered"]
		data, err := event.Inputs.NonIndexed().Pack([32]byte(hash), withdrawal)
		if err != nil {
			panic(err)
		}
		c.Logs = append(c.Logs, map[string]any{"address": c.Custody,
			"topics": []ethcommon.Hash{event.ID, idTopic(id), ethcommon.BytesToHash(from.Bytes())}, "data": hexutil.Bytes(data)})
	}
	return pack(a, "register", id), nil
}
