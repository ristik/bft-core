package vrschema

import (
	"fmt"
	epochrules "github.com/unicitynetwork/bft-core/core/epoch/rules"
	"sort"

	vrword "github.com/unicitynetwork/bft-core/core/encoding/word"
)

// Member is one output member: ten words, abi.encode order.
type Member struct {
	ID             uint64      `json:"id"`
	Generation     uint64      `json:"generation"`
	Weight         uint64      `json:"weight"`
	RawWeight      uint64      `json:"rawWeight"`
	RootNodeWord   vrword.Word `json:"-"`
	RootKeyHash    vrword.Word `json:"-"`
	EVMNodeWord    vrword.Word `json:"-"`
	EVMKeyHash     vrword.Word `json:"-"`
	Payee          [20]byte    `json:"-"`
	ExposureDigest vrword.Word `json:"-"`
}

// MemberWords is the number of words of one member.
const MemberWords = 10

// Words is abi.encode(member).
func (m Member) Words() []byte {
	return vrword.Encode(vrword.U64(m.ID), vrword.U64(m.Generation), vrword.U64(m.Weight), vrword.U64(m.RawWeight), m.RootNodeWord, m.RootKeyHash, m.EVMNodeWord,
		m.EVMKeyHash, AddrWord(m.Payee), m.ExposureDigest)
}

// DecodeMember reads ten words; narrow fields must be zero-padded.
func DecodeMember(b []byte) (Member, error) {
	var m Member
	if len(b) != 32*MemberWords {
		return m, vrword.ErrLength
	}
	var err error
	for i, p := range []*uint64{&m.ID, &m.Generation, &m.Weight, &m.RawWeight} {
		if *p, err = vrword.WordU64(vrword.At(b, i)); err != nil {
			return m, err
		}
	}
	m.RootNodeWord, m.RootKeyHash, m.EVMNodeWord, m.EVMKeyHash = vrword.At(b, 4), vrword.At(b, 5), vrword.At(b, 6), vrword.At(b, 7)
	if m.Payee, err = WordAddr(vrword.At(b, 8)); err != nil {
		return m, err
	}
	m.ExposureDigest = vrword.At(b, 9)
	return m, nil
}

// BindingRef is the registry's binding ref of the member, VRShared._ref: keccak256(abi.encode(rootNodeWord, rootKeyHash, evmNodeWord,
// evmKeyHash, payee)). It is what a rule-support commitment names, so an EVM-key-only rotation (same id, generation and root key)
// still changes it.
func (m Member) BindingRef() vrword.Word {
	return keccak(vrword.Encode(m.RootNodeWord, m.RootKeyHash, m.EVMNodeWord, m.EVMKeyHash, AddrWord(m.Payee)))
}

// MemberHash is h_i = keccak256(abi.encode(member)).
func MemberHash(m Member) vrword.Word { return keccak(m.Words()) }

// MembersDigest is keccak256(abi.encode(MEMBERS_DOMAIN, n, h_1..h_n)) over members in strictly ascending id.
func MembersDigest(ms []Member) (vrword.Word, error) {
	parts := [][]byte{MembersDomain[:], func() []byte { w := vrword.U64(uint64(len(ms))); return w[:] }()}
	for i, m := range ms {
		if i > 0 && ms[i-1].ID >= m.ID {
			return vrword.Word{}, ErrOrder
		}
		h := MemberHash(m)
		parts = append(parts, h[:])
	}
	return keccak(parts...), nil
}

// BoundChange is one entry of the changes digest.
type BoundChange struct {
	ID          uint64      `json:"id"`
	Kind        uint8       `json:"kind"`
	PayloadHash vrword.Word `json:"-"`
}

// ChangesDigest is keccak256(abi.encode(CHANGES_DOMAIN, n_c, (id, kind, payloadHash)...)) over strictly ascending ids.
func ChangesDigest(cs []BoundChange) (vrword.Word, error) {
	n := vrword.U64(uint64(len(cs)))
	parts := [][]byte{ChangesDomain[:], n[:]}
	for i, c := range cs {
		if i > 0 && cs[i-1].ID >= c.ID {
			return vrword.Word{}, ErrOrder
		}
		parts = append(parts, vrword.Encode(vrword.U64(c.ID), vrword.U64(uint64(c.Kind)), c.PayloadHash))
	}
	return keccak(parts...), nil
}

// PayloadHash is keccak256(payload).
func PayloadHash(payload []byte) vrword.Word { return keccak(payload) }

// OutputCommitInput is everything outputCommit binds.
type OutputCommitInput struct {
	Network        vrword.Word
	ChainID        vrword.Word
	Registry       [20]byte
	ResultID       vrword.Word
	Predecessor    vrword.Word
	Attempt        uint64
	ModuleTag      vrword.Word
	Native         bool
	SnapshotDigest vrword.Word
	PolicyDigest   vrword.Word
	MembersDigest  vrword.Word
	KDigest        vrword.Word
	ChangesDigest  vrword.Word
}

// OutputCommit is word9 of the output record.
func OutputCommit(in OutputCommitInput) vrword.Word {
	return keccak(vrword.Encode(OutputDomain, in.Network, in.ChainID, AddrWord(in.Registry), in.ResultID, in.Predecessor, vrword.U64(in.Attempt),
		in.ModuleTag, vrword.BoolWord(in.Native), in.SnapshotDigest, in.PolicyDigest, in.MembersDigest, in.KDigest, in.ChangesDigest))
}

// NativeResultID is keccak256(abi.encode(VR_RESULT_DOMAIN, network, chainid, VR, lastAcked, attempt, origin)).
func NativeResultID(network, chainID vrword.Word, registry [20]byte, lastAcked vrword.Word, attempt uint64, origin vrword.Word) vrword.Word {
	return keccak(vrword.Encode(NativeResult, network, chainID, AddrWord(registry), lastAcked, vrword.U64(attempt), origin))
}

// Registration is the VR registration struct.
type Registration struct {
	RootNodeID string   `json:"rootNodeId"`
	RootKey    []byte   `json:"rootKey"`
	EVMNodeID  string   `json:"evmNodeId"`
	EVMKey     []byte   `json:"evmKey"`
	Payee      [20]byte `json:"-"`
	Nonce      uint64   `json:"nonce"`
}

// ValidShape is the structural check of design section 3.1: node ids 1..128 bytes, 33-byte keys that differ, a nonzero payee. (Curve
// membership is checked by KeyLib at registration.)
func (r Registration) ValidShape() error {
	switch {
	case len(r.RootNodeID) < 1 || len(r.RootNodeID) > 128, len(r.EVMNodeID) < 1 || len(r.EVMNodeID) > 128:
		return fmt.Errorf("%w: node id length", vrword.ErrLength)
	case len(r.RootKey) != 33 || len(r.EVMKey) != 33 || (r.RootKey[0] != 2 && r.RootKey[0] != 3) || (r.EVMKey[0] != 2 && r.EVMKey[0] != 3):
		return fmt.Errorf("%w: key", vrword.ErrLength)
	case string(r.RootKey) == string(r.EVMKey):
		return fmt.Errorf("%w: rootKey == evmKey", vrword.ErrRange)
	case r.Payee == [20]byte{}:
		return fmt.Errorf("%w: zero payee", vrword.ErrRange)
	}
	return nil
}

// RegistrationDigest is the digest both keys sign (65-byte low-s r||s||v, v in {27, 28}, over the digest itself): keccak256(abi.encode(
// DOMAIN, network, chainid, VR, msg.sender, id_or_0, keccak(rootNodeID), keccak(rootKey), keccak(evmNodeID), keccak(evmKey), payee,
// nonce)) with DOMAIN = keccak256("unicity.vr.register") for register (id 0) or keccak256("unicity.vr.binding") for proposeBinding.
func RegistrationDigest(binding bool, network, chainID vrword.Word, registry, sender [20]byte, id uint64, r Registration) vrword.Word {
	d := RegisterDomain
	if binding {
		d = BindingDomain
	}
	return keccak(vrword.Encode(d, network, chainID, AddrWord(registry), AddrWord(sender), vrword.U64(id), keccak([]byte(r.RootNodeID)), keccak(r.RootKey),
		keccak([]byte(r.EVMNodeID)), keccak(r.EVMKey), AddrWord(r.Payee), vrword.U64(r.Nonce)))
}

// MemberOf is the member words of a binding.
func MemberOf(id, generation, weight, rawWeight uint64, r Registration, exposure vrword.Word) Member {
	return Member{ID: id, Generation: generation, Weight: weight, RawWeight: rawWeight, RootNodeWord: keccak([]byte(r.RootNodeID)),
		RootKeyHash: keccak(r.RootKey), EVMNodeWord: keccak([]byte(r.EVMNodeID)), EVMKeyHash: keccak(r.EVMKey), Payee: r.Payee, ExposureDigest: exposure}
}

// PoaExposureDigest is the PoA member exposureDigest (design section 3.7.3): the evmassign custody exposure formula ExposureID with
// deployment = (network word, chain id, VR address), keccak256(abi.encode(keccak256("unicity.p85.exposure"), network, chainid, VR,
// assignment, uint256(id))), where the assignment word is the output's resultId (the one per-output identifier a module holds when it
// composes; freeze decision FD-6).
func PoaExposureDigest(network, chainID vrword.Word, registry [20]byte, resultID vrword.Word, id uint64) vrword.Word {
	return keccak(vrword.Encode(P85ExposureDomain, network, chainID, AddrWord(registry), resultID, vrword.U64(id)))
}

// RuleID is keccak256(bytes("unicity.rule/" + name)).
func RuleID(name string) vrword.Word { return epochrules.RuleID(name) }

// RetirementV2Key is the SealRegistry dedup key keccak256(abi.encode(RECORDS_RETIREMENT_V2, holder, id, generation)).
func RetirementV2Key(holder uint8, id, generation uint64) vrword.Word {
	return keccak(vrword.Encode(RetirementV2, vrword.U64(uint64(holder)), vrword.U64(id), vrword.U64(generation)))
}

// SortMembers orders members by id.
func SortMembers(ms []Member) { sort.Slice(ms, func(i, j int) bool { return ms[i].ID < ms[j].ID }) }
