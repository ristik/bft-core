package vrregistration

import vrword "github.com/unicitynetwork/bft-core/core/encoding/word"

const StandingDomainText = "UNICITY_VALIDATOR_STANDING_SERVICE_V1"

var standingDomain = vrword.Keccak([]byte(StandingDomainText))

type StandingAction uint8

const (
	StandingEnroll StandingAction = iota + 1
	StandingReplace
	StandingResume
	StandingPause
)

// StandingDeployment names the genesis-pinned deployment. Custody and Election are zero in PoA.
type StandingDeployment struct {
	RootNetwork uint64
	RootGenesis vrword.Word
	Network     vrword.Word
	ChainID     vrword.Word
	Registry    [20]byte
	Custody     [20]byte
	Election    [20]byte
}

// StandingOffer names the exact service lifetime, binding version and action authorized by the owner.
type StandingOffer struct {
	Owner             [20]byte
	ID                uint64
	CustodyGeneration uint64
	Version           uint64
	Nonce             uint64
	Action            StandingAction
}

// StandingDigest is the raw Keccak-256 of the fixed-width ABI words in StandingConsent.digest.
func StandingDigest(d StandingDeployment, o StandingOffer, r Registration) vrword.Word {
	return vrword.Keccak(vrword.Encode(
		standingDomain, vrword.U64(d.RootNetwork), d.RootGenesis, d.Network, d.ChainID,
		addressWord(d.Registry), addressWord(d.Custody), addressWord(d.Election), addressWord(o.Owner),
		vrword.U64(o.ID), vrword.U64(o.CustodyGeneration), vrword.U64(o.Version), vrword.U64(o.Nonce), vrword.U64(uint64(o.Action)),
		vrword.Keccak([]byte(r.RootNodeID)), vrword.Keccak(r.RootKey),
		vrword.Keccak([]byte(r.EVMNodeID)), vrword.Keccak(r.EVMKey), addressWord(r.Payee),
	))
}
