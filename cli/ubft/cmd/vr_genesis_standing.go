package cmd

import (
	"errors"
	"fmt"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	vrword "github.com/unicitynetwork/bft-core/core/encoding/word"
	q3format "github.com/unicitynetwork/bft-core/core/epoch/format"
	vrregistration "github.com/unicitynetwork/bft-core/core/signingauthority/registration"
	vrschema "github.com/unicitynetwork/bft-core/evm/registry/schema"
)

type vrInputStandingConsent struct {
	RootNetwork uint64            `json:"rootNetwork"`
	RootGenesis string            `json:"rootGenesis"`
	Proofs      []vrStandingProof `json:"proofs"`
}

type vrStandingProof struct {
	Owner         hexutil.Bytes `json:"owner"`
	Root          hexutil.Bytes `json:"root"`
	EVM           hexutil.Bytes `json:"evm"`
	RootTransport hexutil.Bytes `json:"rootTransport"`
	EVMTransport  hexutil.Bytes `json:"evmTransport"`
}

func vrStandingGenesis(v vrVerifyInput, state vrStorage) error {
	in := v.input
	proof := in.StandingConsent
	if proof == nil {
		return nil
	}
	cfg, err := q3format.ConfigOf(v.tb, q3format.Q3ConfigCheckpointConsent)
	if err != nil {
		return err
	}
	if proof.RootNetwork != cfg.Network || proof.RootGenesis != lowerHex(cfg.Genesis[:]) ||
		len(proof.Proofs) != len(in.Identities) {
		return fmt.Errorf("%w: standing authorizations do not name the genesis network and every identity", ErrVRGenesis)
	}
	net, err := vrHex("network", in.Network, 32)
	if err != nil {
		return err
	}
	d := vrregistration.StandingDeployment{
		RootNetwork: cfg.Network, RootGenesis: cfg.Genesis, Network: vrword.Word(net),
		ChainID: vrword.U64(in.ChainID), Registry: vrschema.ValidatorRegistry,
	}
	var generation uint64
	if in.Pos != nil {
		var c, e common.Address
		var err1, err2 error
		c, err1 = vrAddress("standing custody", v.deployment.Custody)
		e, err2 = vrAddress("standing election", v.deployment.Election)
		if err = errors.Join(err1, err2); err != nil {
			return err
		}
		if in.Pos.RootNetwork != proof.RootNetwork || in.Pos.RootGenesis != proof.RootGenesis {
			return fmt.Errorf("%w: the standing and PoS root genesis domains differ", ErrVRGenesis)
		}
		d.Custody, d.Election, generation = c, e, 1
	}
	for i, word := range []vrword.Word{
		vrword.U64(d.RootNetwork), d.RootGenesis, d.Network, d.ChainID, vrword.AddrWord(d.Registry),
		vrword.AddrWord(d.Custody), vrword.AddrWord(d.Election),
	} {
		state.set(vrschema.VRSlot(50+uint64(i)), word)
	}
	for i, p := range in.Identities {
		if err := vrGenesisStandingSeat(state, d, p, proof.Proofs[i], generation); err != nil {
			return fmt.Errorf("%w: genesis standing consent for ID %d: %w", ErrVRGenesis, p.ID, err)
		}
	}
	return nil
}

func vrGenesisStandingSeat(state vrStorage, d vrregistration.StandingDeployment, row vrInputIdentity, proof vrStandingProof, generation uint64) error {
	rk, err1 := vrHex("root key", row.RootKey, 33)
	ek, err2 := vrHex("EVM key", row.EVMKey, 33)
	owner, err3 := vrAddress("owner", row.Owner)
	payee, err4 := vrAddress("payee", row.Payee)
	if err := errors.Join(err1, err2, err3, err4); err != nil {
		return err
	}
	r := vrregistration.Registration{RootNodeID: row.RootNodeID, RootKey: rk, EVMNodeID: row.EVMNodeID, EVMKey: ek, Payee: payee}
	o := vrregistration.StandingOffer{Owner: owner, ID: row.ID, CustodyGeneration: generation, Version: 1, Action: vrregistration.StandingEnroll}
	digest := vrregistration.StandingDigest(d, o, r)
	err1 = vrregistration.VerifyStandingOwner(digest, owner, proof.Owner)
	err2 = vrregistration.VerifyStandingService(digest, r, vrregistration.StandingProofs{
		Root: proof.Root, EVM: proof.EVM, RootTransport: proof.RootTransport, EVMTransport: proof.EVMTransport,
	})
	if err := errors.Join(err1, err2); err != nil {
		return err
	}
	rn, en := vrword.Keccak([]byte(r.RootNodeID)), vrword.Keccak([]byte(r.EVMNodeID))
	rt, err1 := vrregistration.StandingPeerKey(r.RootNodeID)
	et, err2 := vrregistration.StandingPeerKey(r.EVMNodeID)
	if err := errors.Join(err1, err2); err != nil {
		return err
	}
	for _, claim := range []struct {
		word vrword.Word
		role uint64
	}{{rn, 3}, {en, 4}, {vrword.Keccak(rt), 1}, {vrword.Keccak(et), 2}} {
		slot := vrschema.MapSlot(claim.word, vrschema.VRSlot(39))
		tag := vrword.U64(row.ID<<8 | claim.role)
		if have := state[slot]; have != (vrword.Word{}) && have != tag {
			return errors.New("node ID or transport key has another permanent claim")
		}
		state.set(slot, tag)
	}
	k := vrschema.MapSlot(vrword.U64(row.ID), vrschema.VRSlot(58))
	state.set(k, packed([3]uint64{0, 8, 1}, [3]uint64{8, 8, 1}, [3]uint64{16, 8, 1}))
	state.set(vrschema.SlotAdd(k, 1), vrword.U64(1))
	ident := vrschema.MapSlot(vrword.U64(row.ID), vrschema.VRSlot(38))
	state.set(vrschema.StandingOfferSlot(row.ID, 1, 0), state[vrschema.SlotAdd(ident, 1)])
	state.set(vrschema.StandingOfferSlot(row.ID, 1, 1), digest)
	state.set(vrschema.StandingOfferSlot(row.ID, 1, 2), vrword.U64(generation))
	return nil
}
