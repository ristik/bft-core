package checkpoint

import (
	"crypto"
	"fmt"

	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/votesig"
	"github.com/unicitynetwork/bft-go-base/types"
)

// An operator or auditor opens a checkpoint with the deployment identity it obtained itself, never with one a mirror offers (design §3 step 1 and
// 3): the genesis trust base and entry, the two pins, and the entries either side of the handoff. This is the offline half of the audit; it reads no
// network and no store.

// Deployment is what an auditor has from its own release, independently of any evidence source.
type Deployment struct {
	Pins Pins
	// Genesis is the chain's genesis trust base and GenesisEntry the entry it gives; both are what the pins name.
	Genesis      *types.RootTrustBaseV1
	GenesisEntry *types.RootTrustBaseV2
	// Scheme is the signing scheme of the outgoing epoch's certificates: 1 for the genesis-era chain, 2 once the chain is domain-bound.
	Scheme uint64
}

// SigningConfig is the votesig configuration of an epoch of this deployment. It names the genesis identity itself, so a certificate cannot be
// verified against a committee of another chain that happens to sign the same bytes.
func SigningConfig(genesis *types.RootTrustBaseV1, scheme uint64) (votesig.Config, error) {
	if genesis == nil {
		return votesig.Config{}, fmt.Errorf("%w: the genesis trust base is required", ErrProfile)
	}
	c := votesig.Config{Scheme: scheme, Network: uint64(genesis.NetworkID), UTB: true, UTBFinal: true}
	if scheme == votesig.SchemeDomainBound {
		root, err := genesis.Hash(crypto.SHA256)
		if err != nil {
			return votesig.Config{}, fmt.Errorf("%w: genesis trust base: %w", ErrProfile, err)
		}
		c.Genesis = [hashLen]byte(root)
	}
	if err := c.Validate(); err != nil {
		return votesig.Config{}, fmt.Errorf("%w: %w", ErrProfile, err)
	}
	return c, nil
}

// Audited is one opened checkpoint: what the evidence proves and how the bytes travelled.
type Audited struct {
	Verified
	Profile       Profile
	Digest        [hashLen]byte // of the sidecar bytes: for transfer only, never chain authority
	Size          int
	Network       uint64
	PreviousEpoch uint64
}

// OpenEvidence opens one sidecar against the auditor's own deployment. previous is the entry the handoff was made from and entry the successor
// entry the sidecar is for; both must be the ones the auditor authenticated (a pinned history or the signed entries it verified itself). The
// sidecar's bytes, not the source, decide what is proven: a mirror can withhold or corrupt the object, and the answer is a refusal.
func OpenEvidence(d Deployment, previous, entry *types.RootTrustBaseV2, raw []byte, limits Limits) (Audited, error) {
	profile, err := ProfileOf(d.Genesis, d.GenesisEntry, d.Pins)
	if err != nil {
		return Audited{}, err
	}
	signing, err := SigningConfig(d.Genesis, d.Scheme)
	if err != nil {
		return Audited{}, err
	}
	e, err := Import(raw, limits)
	if err != nil {
		return Audited{}, err
	}
	v, err := Verify(Trust{Profile: profile, Previous: previous, Entry: entry, Signing: signing}, e)
	if err != nil {
		return Audited{}, err
	}
	if v.Descriptor.Network != uint64(d.Genesis.NetworkID) {
		return Audited{}, fmt.Errorf("%w: another network", ErrEntry)
	}
	a := Audited{Verified: v, Profile: profile, Digest: Digest(raw), Size: len(raw), Network: v.Descriptor.Network}
	if previous != nil {
		a.PreviousEpoch = previous.Epoch
	}
	return a, nil
}
